"""What the model is asked for from a Frigate log: one target per correlator indicator and log type.

The attack comes from the case: each correlator indicator's DPI attack name, ATT&CK
technique and attacker IP (``case_input`` helpers). SOURCES_BY_ATTACK says in which
of the parsed log types that attack shows up; for each of them the target holds:

    events       the log type's events of the attack: those of the attacker IP for
                 a log type with the client address (IP_LOG_TYPES), else those in the
                 attack's time window (from the indicator's DPI events)
    stats        per field of PROMPT_FIELDS, the most frequent values with counts;
                 and, when the attack has a correlation (CORRELATION_BY_ATTACK), the
                 most events (event_count) or distinct values (value_count) seen
                 within its timespan
    model_input  one paragraph for the model: the attack, the log and its Sigma
                 logsource, the field names, the observed values and the correlation

The statistics only describe the events; nothing here decides what is malicious.
A log type without events of the attack gives no target (the reason is returned).
The attacker IP is used to select the events but is not put in the model input,
so the rule describes the behaviour, not this one address.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from sigmagen.api.case_input import attack_names, indicator_src_ip, techniques_for
from sigmagen.logs.common import PARSER_BY_TYPE, fields_of

# DPI attack name -> the log types it shows up in.
SOURCES_BY_ATTACK: dict[str, tuple[str, ...]] = {
    "Brute Force Authentication": ("nginx_access", "frigate_app"),
    "Port Scan": ("nginx_access",),
    "SQL Injection Payload": ("nginx_access", "frigate_app"),
    # Slow HTTP DoS: the held connections end as nginx access lines (400 / 408 / 405).
    "Slowloris Header Exhaustion": ("nginx_access",),
    "Slow Read Window Exhaustion": ("nginx_access",),
    "R.U.D.Y. Payload Exhaustion": ("nginx_access",),
}
# DPI attack name -> the Sigma correlation its rule needs (none: a single-event rule).
# Used for a log type only when it has the correlation's fields.
CORRELATION_BY_ATTACK: dict[str, dict] = {
    "Brute Force Authentication": {"type": "event_count", "group-by": ["c-ip"], "timespan": "5m"},
    "Port Scan": {"type": "value_count", "field": "c-uri", "group-by": ["c-ip"], "timespan": "5m"},
}
# The fields whose values are described to the model, per log type.
PROMPT_FIELDS: dict[str, tuple[str, ...]] = {
    "nginx_access": ("cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent"),
    "nginx_error": ("log_level", "message", "cs-method", "c-uri"),
    "frigate_app": ("logger", "log_level", "message", "db_username"),
    "go2rtc": ("log_level", "module", "message"),
    "s6": ("service", "action", "message"),
}
# How each log type is named in the model input.
LOG_NAMES: dict[str, str] = {
    "nginx_access": "Frigate nginx access log",
    "nginx_error": "Frigate nginx error log",
    "frigate_app": "Frigate application log",
    "go2rtc": "Frigate go2rtc streaming server log",
    "s6": "Frigate s6 service supervisor log",
}
# Log types whose events carry the client address (c-ip): selected by attacker IP.
IP_LOG_TYPES = ("nginx_access", "nginx_error")
# Values of these fields are grouped with their digits ignored (payloads, generated
# paths), each group shown by its most frequent value.
GROUPED_FIELDS = ("c-uri", "cs-uri-stem", "cs-uri-query", "message", "db_username")
# Query strings: described by the parameters that differ between the events.
QUERY_FIELDS = ("cs-uri-query",)
TOP_VALUES = 3
VALUE_CHARS = 60
MAX_INPUT_CHARS = 600
# A start this long that every value of a field shares is shown once as "..." (e.g.
# the fixed parameters before an injected one), so the part that differs is seen.
MIN_COMMON_PREFIX = 20
# (values per field, characters per value) tried in turn until the input fits.
_FIT_STEPS = ((3, 60), (2, 60), (2, 40), (1, 40), (1, 30))
# Added before and after the DPI events' span to make the attack window.
WINDOW_PAD = timedelta(minutes=5)

_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_TIMESPAN_RE = re.compile(r"^(\d+)([smhd])$")
_TIMESPAN_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_time(value) -> Optional[datetime]:
    """An ISO 8601 time (nanoseconds and a trailing Z allowed) as an aware datetime; naive = UTC."""
    if not isinstance(value, str) or not value:
        return None
    text = _FRACTION_RE.sub(r"\1", value.strip().replace("Z", "+00:00"))
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _timespan(text: str) -> timedelta:
    m = _TIMESPAN_RE.match(text)
    return timedelta(**{_TIMESPAN_UNITS[m.group(2)]: int(m.group(1))})


def attack_window(src_ip: Optional[str], dpi_events: list[dict]) -> Optional[tuple[datetime, datetime]]:
    """From the first to the last DPI event of the IP (plus its duration), padded by
    WINDOW_PAD; None without a DPI event time."""
    starts, ends = [], []
    for event in dpi_events:
        if not src_ip or event.get("src_ip") != src_ip:
            continue
        start = parse_time(event.get("timestamp"))
        if start is None:
            continue
        evidence = event.get("dpi_evidence") if isinstance(event.get("dpi_evidence"), dict) else {}
        duration = evidence.get("duration_seconds")
        seconds = duration if isinstance(duration, (int, float)) and duration > 0 else 0
        starts.append(start)
        ends.append(start + timedelta(seconds=seconds))
    if not starts:
        return None
    return min(starts) - WINDOW_PAD, max(ends) + WINDOW_PAD


def select_events(events: list[dict], log_type: str, src_ip: Optional[str],
                  window: Optional[tuple[datetime, datetime]]) -> tuple[list[dict], Optional[str]]:
    """The events of the attack in this log type, or [] and why there are none."""
    typed = [e for e in events if e.get("log_type") == log_type]
    if not typed:
        return [], f"no {log_type} events in the log"
    if log_type in IP_LOG_TYPES:
        if not src_ip:
            return [], "the indicator has no attacker IP"
        selected = [e for e in typed if e.get("c-ip") == src_ip]
        return selected, None if selected else f"no {log_type} events of {src_ip}"
    if window is None:
        return [], "no attack time window (no DPI event time for the indicator)"
    start, end = window
    selected = [e for e in typed if (t := parse_time(e.get("timestamp"))) and start <= t <= end]
    return selected, None if selected else f"no {log_type} events in the attack window"


def _clean(value, chars: int = VALUE_CHARS) -> str:
    """A value safe to quote in one line of the model input (no ': ', which breaks the
    YAML when the model copies the input into the description)."""
    text = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))).strip()
    text = text.replace('"', "'").replace(": ", " ")
    return text if len(text) <= chars else text[:chars].rstrip() + "..."


def _common_prefix(values: list[str]) -> str:
    """The start all values share, cut back to its last separator; '' when shorter than
    MIN_COMMON_PREFIX or only one distinct value."""
    if len(set(values)) < 2:
        return ""
    prefix = values[0]
    for value in values[1:]:
        while not value.startswith(prefix):
            prefix = prefix[:-1]
    prefix = prefix[:max(prefix.rfind(c) for c in "&/=?;, ") + 1]
    return prefix if len(prefix) >= MIN_COMMON_PREFIX else ""


def _params(query: str) -> list[str]:
    return [p for p in str(query).split("&") if p]


def _constant_params(values: list) -> list[str]:
    """The key=value pairs every query has, in order; [] when the queries are all the same."""
    if len(set(values)) < 2:
        return []
    common = set(_params(values[0]))
    for value in values[1:]:
        common &= set(_params(value))
    return [p for p in _params(values[0]) if p in common]


def _without_params(query, constant: list[str]) -> str:
    return "&".join(p for p in _params(query) if p not in constant) or "(no other parameter)"


def field_stats(events: list[dict], fields: tuple[str, ...]) -> dict[str, dict]:
    """Per field present in the events: its distinct values and the most frequent ones,
    [(value, count)] (for GROUPED_FIELDS, per digit-free group, shown by its most
    frequent value), and the start all its values share (``common_prefix``, else "").
    For QUERY_FIELDS the key=value pairs every value has (``constant_params``) are
    taken out of the values, so the counts are of the parameters that differ."""
    stats = {}
    for field in fields:
        values = [e[field] for e in events if e.get(field) not in (None, "")]
        if not values:
            continue
        constant = _constant_params(values) if field in QUERY_FIELDS else []
        if constant:
            values = [_without_params(v, constant) for v in values]
        if field in GROUPED_FIELDS:
            groups: dict[str, Counter] = {}
            for value in values:
                groups.setdefault(re.sub(r"\d+", "0", str(value)), Counter())[value] += 1
            ranked = sorted(groups.values(), key=lambda c: -sum(c.values()))
            top = [(c.most_common(1)[0][0], sum(c.values())) for c in ranked]
            distinct = len(groups)
        else:
            counts = Counter(values)
            top = counts.most_common()
            distinct = len(counts)
        stats[field] = {"distinct": distinct, "top": top[:TOP_VALUES],
                        "common_prefix": "" if constant else _common_prefix([str(v) for v in values]),
                        "constant_params": constant}
    return stats


def correlation_max(events: list[dict], correlation: dict) -> int:
    """Most events (event_count) or distinct values of the field (value_count) of one
    group-by value within the correlation's timespan."""
    span = _timespan(correlation["timespan"])
    groups: dict[tuple, list] = {}
    for event in events:
        t = parse_time(event.get("timestamp"))
        if t is not None:
            groups.setdefault(tuple(event.get(f) for f in correlation["group-by"]), []).append((t, event))
    best = 0
    for items in groups.values():
        items.sort(key=lambda x: x[0])
        start = 0
        for end in range(len(items)):
            while items[end][0] - items[start][0] > span:
                start += 1
            window = items[start:end + 1]
            if correlation["type"] == "value_count":
                n = len({e.get(correlation["field"]) for _, e in window if e.get(correlation["field"]) is not None})
            else:
                n = len(window)
            best = max(best, n)
    return best


def _logsource_text(logsource: dict) -> str:
    return ", ".join(f"{k} {v}" for k, v in logsource.items())


def _observed_parts(stats: dict, top: int, chars: int) -> list[str]:
    parts = []
    for field, s in stats.items():
        cut = len(s.get("common_prefix", ""))
        values = ", ".join(f"{'...' if cut else ''}{_clean(str(v)[cut:], chars)} ({n})"
                           for v, n in s["top"][:top])
        more = s["distinct"] - min(top, len(s["top"]))
        constant = s.get("constant_params")
        name = f"{field} (all with {_clean('&'.join(constant), chars)})" if constant else field
        parts.append(f"{name} {values}" + (f" and {more} other values" if more > 0 else ""))
    return parts


def _correlation_text(correlation: dict, observed: int) -> str:
    group = ", ".join(correlation["group-by"])
    if correlation["type"] == "value_count":
        return (f"Correlate with value_count of {correlation['field']} grouped by {group} within "
                f"{correlation['timespan']}, observed at most {observed} distinct values.")
    return (f"Correlate with {correlation['type']} grouped by {group} within {correlation['timespan']}, "
            f"observed at most {observed} events.")


def model_input(attack: str, techniques: list[dict], log_type: str, n_events: int, stats: dict,
                correlation: Optional[dict], observed: Optional[int]) -> str:
    """The target's paragraph for the model, at most MAX_INPUT_CHARS: fewer and shorter
    values per field (_FIT_STEPS), then fewer fields, when it would be longer."""
    parser = PARSER_BY_TYPE[log_type]
    technique = f" ({techniques[0]['id']} {techniques[0]['name']})" if techniques else ""
    fields = list(dict.fromkeys(
        [f for f in PROMPT_FIELDS[log_type] if f in stats]
        + ([*correlation["group-by"], *([correlation["field"]] if "field" in correlation else [])]
           if correlation else [])))
    head = (f"{attack}{technique} against Frigate, in the {LOG_NAMES[log_type]} "
            f"(logsource {_logsource_text(parser.logsource)}). Fields {', '.join(fields)}.")
    tail = _correlation_text(correlation, observed) if correlation else ""

    def text(parts: list[str]) -> str:
        observed_part = f" Observed in {n_events} events, {'; '.join(parts)}." if parts else ""
        return " ".join(p for p in (head + observed_part, tail) if p)

    for top, chars in _FIT_STEPS:
        parts = _observed_parts(stats, top, chars)
        if len(text(parts)) <= MAX_INPUT_CHARS:
            return text(parts)
    while parts and len(text(parts)) > MAX_INPUT_CHARS:
        parts = parts[:-1]
    return text(parts)


def build_targets(indicator: dict, dpi_events: list[dict],
                  events: list[dict]) -> tuple[list[dict], list[dict]]:
    """
    The targets of one indicator for one parsed log (``events``), and the log types
    left out with the reason: ([target], [{"indicator_id", "log_type", "reason"}]).
    """
    ind_id = indicator.get("id")
    src_ip = indicator_src_ip(indicator)
    names, _ = attack_names(indicator, src_ip, dpi_events)
    attack = next((n for n in names if n in SOURCES_BY_ATTACK), None)
    if attack is None:
        reason = (f"attack {', '.join(names)} has no Frigate log types (SOURCES_BY_ATTACK)" if names
                  else "the indicator has no DPI attack name")
        return [], [{"indicator_id": ind_id, "log_type": None, "reason": reason}]
    techniques = techniques_for([attack])
    window = attack_window(src_ip, dpi_events)

    targets, skipped = [], []
    for log_type in SOURCES_BY_ATTACK[attack]:
        selected, reason = select_events(events, log_type, src_ip, window)
        if not selected:
            skipped.append({"indicator_id": ind_id, "log_type": log_type, "reason": reason})
            continue
        correlation = CORRELATION_BY_ATTACK.get(attack)
        needed = [*(correlation or {}).get("group-by", []), *([correlation["field"]] if correlation and "field" in correlation else [])]
        if correlation and not set(needed) <= set(fields_of(log_type)):
            correlation = None
        stats = field_stats(selected, PROMPT_FIELDS[log_type])
        observed = correlation_max(selected, correlation) if correlation else None
        targets.append({
            "id": f"{ind_id}#{log_type}",
            "indicator_id": ind_id,
            "src_ip": src_ip,
            "attack": attack,
            "techniques": techniques,
            "log_type": log_type,
            "logsource": dict(PARSER_BY_TYPE[log_type].logsource),
            "fields": fields_of(log_type),
            "events": len(selected),
            "window": [t.isoformat() for t in window] if window and log_type not in IP_LOG_TYPES else None,
            "stats": stats,
            "correlation": {**correlation, "observed_max": observed} if correlation else None,
            "model_input": model_input(attack, techniques, log_type, len(selected), stats,
                                       correlation, observed),
            "_events": selected,   # for the template rule (api/templates.py); not written out
        })
    return targets, skipped

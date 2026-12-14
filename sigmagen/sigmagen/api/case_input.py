"""Build the model input for one correlator indicator of a forensic case.

Used by ``POST /generate/case`` (api/app.py). For each indicator the prompt
variant decides the text the model gets:

    "full"  the indicator's description (the correlator's forensic report)
    "v0"    the indicator's DPI attack name(s), e.g. "Slowloris Header Exhaustion"
    "v1"    v0 + one sentence of the observed network behaviour and port, built
            from the DPI evidence by a template per analyzer (V1_TEMPLATES)
    "v2"    v0 + the attack's ATT&CK technique (ATTACK_TECHNIQUES)

The attack names come from the DPI events of the indicator's IP in the DPI file
the bundle was correlated with, else from the "... via DPI: <attack>" activity in
the indicator's name. Building never raises because of the DPI data: a missing or
odd field drops that part of the sentence, and a template that fails falls back to
the v0 text, with the reason recorded in the input source.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Callable, Optional

# Highest port treated as a service port. Above it is the client's ephemeral side
# (Linux uses 32768-60999, Windows 49152-65535), e.g. a DPI event recorded in the
# reverse direction.
_MAX_SERVICE_PORT = 32767
# Longest model input; a long DPI value can never blow up the prompt.
_MAX_INPUT_CHARS = 300

# ATT&CK technique for each DPI analyzer's attack (keyed by the attack name without
# "DPI: "). Used for every case rule's tags (header step) and, by the "v2" variant,
# in the model input. Chosen by hand: SigmaGen's retrieval maps most of these names
# to unrelated techniques (checked 2026-10-11).
_EXHAUSTION_FLOOD = {"id": "T1499.003", "name": "Application Exhaustion Flood", "tactic": "impact"}
ATTACK_TECHNIQUES: dict[str, dict] = {
    "Slowloris Header Exhaustion": _EXHAUSTION_FLOOD,
    "R.U.D.Y. Payload Exhaustion": _EXHAUSTION_FLOOD,
    "Slow Read Window Exhaustion": _EXHAUSTION_FLOOD,
    "Port Scan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "discovery"},
    "Brute Force Authentication": {"id": "T1110", "name": "Brute Force", "tactic": "credential-access"},
    "SQL Injection Payload": {"id": "T1190", "name": "Exploit Public-Facing Application",
                              "tactic": "initial-access"},
}


# ---------------------------------------------------------------------------
# DPI events and attack names
# ---------------------------------------------------------------------------

def read_dpi_events(path: Optional[Path]) -> list[dict]:
    """The events of a DPI JSONL file (one JSON object per line); [] without a file."""
    if path is None:
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def indicator_src_ip(indicator: dict) -> Optional[str]:
    """Pull the attacker IP out of the correlator's "[ipv4-addr:value = 'x']" pattern."""
    match = re.search(r"ipv4-addr:value\s*=\s*'([^']+)'", indicator.get("pattern", ""))
    return match.group(1) if match else None


def attack_name(activity: str) -> str:
    """'DPI: Slowloris Header Exhaustion' -> 'Slowloris Header Exhaustion'."""
    return re.sub(r"^DPI:\s*", "", activity.strip())


def _ip_events(src_ip: Optional[str], dpi_events: list[dict]) -> list[dict]:
    return [e for e in dpi_events if src_ip and e.get("src_ip") == src_ip and e.get("attack_type")]


def attack_names(indicator: dict, src_ip: Optional[str],
                 dpi_events: list[dict]) -> tuple[list[str], str]:
    """
    The DPI attack name(s) of an indicator, and where they came from: the
    attack types of its IP in the DPI file the bundle was correlated with; else
    the DPI activity named in the indicator ("... via DPI: <attack>"); else none.
    """
    names = []
    for event in _ip_events(src_ip, dpi_events):
        name = attack_name(str(event["attack_type"]))
        if name and name not in names:
            names.append(name)
    if names:
        return names, "dpi_attack_type"

    match = re.search(r"\bvia (DPI:.+)$", indicator.get("name") or "")
    if match:
        return [attack_name(match.group(1))], "indicator_name"
    return [], "none"


def techniques_for(names: list[str]) -> list[dict]:
    """The mapped ATT&CK techniques of these attack names (unmapped names are left out)."""
    found = []
    for name in names:
        technique = ATTACK_TECHNIQUES.get(name)
        if technique and technique not in found:
            found.append(technique)
    return found


# ---------------------------------------------------------------------------
# V1 templates: one sentence of observed behaviour per analyzer
# ---------------------------------------------------------------------------
# Each template gets the events of one attack for one IP and returns the sentence
# after "<attack name>, with ", or None when the evidence is too thin. Fields are read
# defensively: a missing, zero or odd value only drops its part of the sentence.

def _evidence(event: dict) -> dict:
    ev = event.get("dpi_evidence")
    return ev if isinstance(ev, dict) else {}


def _number(value) -> Optional[float]:
    """A finite, non-negative number, else None (bools are not numbers here)."""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 and number == number and number != float("inf") else None


def _max_evidence(events: list[dict], key: str, positive: bool = True) -> Optional[float]:
    values = [_number(_evidence(e).get(key)) for e in events]
    values = [v for v in values if v is not None and (v > 0 or not positive)]
    return max(values) if values else None


def _min_evidence(events: list[dict], key: str) -> Optional[float]:
    values = [v for v in (_number(_evidence(e).get(key)) for e in events) if v is not None]
    return min(values) if values else None


def _fmt(number: float) -> str:
    """12.0 -> '12', 0.456 -> '0.46', 307.8 -> '308' (rounded for a readable sentence)."""
    if number >= 10:
        return str(round(number))
    return f"{number:.2f}".rstrip("0").rstrip(".") or "0"


def _ports(events: list[dict]) -> Optional[str]:
    """Up to 3 service ports (most frequent first), e.g. '80' or '80, 443'."""
    counts = Counter()
    for e in events:
        port = _number(e.get("dest_port"))
        if port is not None and 0 < port <= _MAX_SERVICE_PORT and port == int(port):
            counts[int(port)] += 1
    if not counts:
        return None
    return ", ".join(str(p) for p, _ in counts.most_common(3))


def _join(*parts: Optional[str]) -> str:
    return " ".join(p for p in parts if p)


def _slowloris(events: list[dict]) -> Optional[str]:
    ports = _ports(events)
    duration = _max_evidence(events, "connection_duration_seconds")
    unterminated = any(_evidence(e).get("missing_terminator") is True for e in events)
    if not (ports or duration or unterminated):
        return None
    return _join(
        "connections",
        f"to TCP port {ports}" if ports else None,
        f"held open for about {_fmt(duration)} seconds" if duration else "held open",
        "while sending partial request headers that never end with the blank-line terminator"
        if unterminated else "while sending partial request headers",
    )


def _rudy(events: list[dict]) -> Optional[str]:
    ports = _ports(events)
    declared = _max_evidence(events, "declared_content_length")
    chunk = _max_evidence(events, "avg_chunk_size_bytes")
    interval = _max_evidence(events, "avg_inter_arrival_time_sec")
    if not (declared or chunk or interval):
        return None
    return _join(
        "HTTP POST bodies",
        f"to TCP port {ports}" if ports else None,
        f"declared as {_fmt(declared)} bytes" if declared else None,
        "but" if declared else None,
        f"sent in chunks of about {_fmt(chunk)} byte{'' if _fmt(chunk) == '1' else 's'}"
        if chunk else "sent in small chunks",
        f"every {_fmt(interval)} seconds" if interval else None,
    )


def _slow_read(events: list[dict]) -> Optional[str]:
    ports = _ports(events)
    window = _min_evidence(events, "min_window_size_advertised")  # 0 is meaningful here
    ratio = _max_evidence(events, "low_window_packet_ratio")
    if window is None and not ratio:
        return None
    return _join(
        "a client reading HTTP responses",
        f"from TCP port {ports}" if ports else None,
        f"while advertising a TCP window of {_fmt(window)} bytes or less" if window is not None
        else "while advertising a near-zero TCP window",
        f"on {_fmt(min(ratio, 1) * 100)}% of packets" if ratio else None,
    )


def _port_scan(events: list[dict]) -> Optional[str]:
    count = _max_evidence(events, "unique_ports_scanned")
    hosts = _max_evidence(events, "unique_targets_hit")
    low = high = None
    for e in events:
        port_range = _evidence(e).get("port_range")
        if isinstance(port_range, list) and len(port_range) == 2:
            a, b = _number(port_range[0]), _number(port_range[1])
            if a is not None and b is not None and 0 < a <= b <= 65535:
                low = a if low is None else min(low, a)
                high = b if high is None else max(high, b)
    if not count:
        return None
    return _join(
        f"one source connecting to {_fmt(count)} different TCP ports",
        f"({_fmt(low)}-{_fmt(high)})" if low is not None and high is not None and low != high else None,
        f"on {_fmt(hosts)} host{'s' if hosts != 1 else ''}" if hosts else None,
    )


def _brute_force(events: list[dict]) -> Optional[str]:
    ports = _ports(events)
    attempts = sum(_number(_evidence(e).get("total_attempts")) or 0 for e in events)
    creds = _max_evidence(events, "unique_credentials_tried")
    if not attempts:
        return None
    return _join(
        f"{_fmt(attempts)} login attempts",
        f"with {_fmt(creds)} different credentials" if creds else None,
        f"against TCP port {ports}" if ports else None,
    )


def _clean_snippet(value, limit: int = 60) -> Optional[str]:
    """A payload sample safe to quote in one line: printable, single-spaced, short."""
    if not isinstance(value, str):
        return None
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", value)
    text = re.sub(r"\s+", " ", text).strip().replace('"', "'")
    if not text:
        return None
    return text if len(text) <= limit else text[:limit].rstrip() + "..."


def _sql_injection(events: list[dict]) -> Optional[str]:
    ports = _ports(events)
    snippet = next((s for s in (_clean_snippet(_evidence(e).get("payload_snippet")) for e in events) if s),
                   None)
    if not (ports or snippet):
        return None
    return _join(
        "HTTP requests",
        f"to TCP port {ports}" if ports else None,
        f'with SQL injection payloads such as "{snippet}"' if snippet else "with SQL injection payloads",
    )


# =============================================================================
# V1_TEMPLATES: the observed-behaviour sentence for each DPI analyzer's attack.
# An attack without an entry keeps the v0 text (its name).
# =============================================================================
V1_TEMPLATES: dict[str, Callable[[list[dict]], Optional[str]]] = {
    "Slowloris Header Exhaustion": _slowloris,
    "R.U.D.Y. Payload Exhaustion": _rudy,
    "Slow Read Window Exhaustion": _slow_read,
    "Port Scan": _port_scan,
    "Brute Force Authentication": _brute_force,
    "SQL Injection Payload": _sql_injection,
}

# Where each attack shows up, appended to the v1 text to steer the rule towards
# network / web telemetry (the model defaults to host process and connection logs).
_WEB_LOGS = "web server or proxy logs"
_NETWORK_LOGS = "firewall or network traffic logs"
V1_LOGSOURCE_HINTS: dict[str, str] = {
    "Slowloris Header Exhaustion": _WEB_LOGS,
    "R.U.D.Y. Payload Exhaustion": _WEB_LOGS,
    "Slow Read Window Exhaustion": _WEB_LOGS,
    "SQL Injection Payload": _WEB_LOGS,
    "Port Scan": _NETWORK_LOGS,
    "Brute Force Authentication": _NETWORK_LOGS,
}


def _v1_text(name: str, src_ip: Optional[str], dpi_events: list[dict]) -> tuple[str, Optional[str]]:
    """
    '<name>, with <behaviour>, as seen in <logs>' and None, or the bare name and
    the reason it fell back. No ": " in the text: the model copies the input into
    the rule's description unquoted, where ": " breaks the YAML (2026-10-11 run).
    """
    template = V1_TEMPLATES.get(name)
    if template is None:
        return name, "no v1 template"
    events = [e for e in _ip_events(src_ip, dpi_events) if attack_name(str(e["attack_type"])) == name]
    if not events:
        return name, "no DPI events"
    try:
        sentence = template(events)
    except Exception as exc:  # never let odd DPI data fail the indicator
        return name, f"v1 template failed: {type(exc).__name__} {exc}"
    if not sentence or len(sentence) < 15:
        return name, "not enough DPI evidence"
    text = f"{name}, with {sentence}"
    hint = V1_LOGSOURCE_HINTS.get(name)
    if hint:
        text += f", as seen in {hint}"
    return text.replace(": ", " "), None


# ---------------------------------------------------------------------------
# Model input
# ---------------------------------------------------------------------------

def model_input(variant: str, indicator: dict, src_ip: Optional[str],
                dpi_events: list[dict]) -> tuple[Optional[str], str]:
    """
    The text given to the model for one indicator, and where it came from.

    "full": the indicator's description (the correlator's forensic report).
    "v0":   the indicator's DPI attack name(s) (see attack_names), e.g.
            "Slowloris Header Exhaustion"; None (indicator skipped) without one.
    "v1":   each attack as "<name>, with <observed behaviour>, as seen in <logs>"
            from V1_TEMPLATES and V1_LOGSOURCE_HINTS (see _v1_text); an
            attack whose template has nothing to say stays as in v0 (the source
            says why).
    "v2":   v0 with each attack's ATT&CK technique from ATTACK_TECHNIQUES, e.g.
            "Slowloris Header Exhaustion (MITRE ATT&CK T1499.003 Application
            Exhaustion Flood)"; an attack missing from the table stays as in v0.
    """
    if variant not in ("v0", "v1", "v2"):
        return (indicator.get("description") or "").strip() or None, "description"

    names, source = attack_names(indicator, src_ip, dpi_events)
    if not names:
        return None, source

    if variant == "v1":
        texts, fallbacks = [], []
        for name in names:
            text, reason = _v1_text(name, src_ip, dpi_events)
            texts.append(text)
            if reason:
                fallbacks.append(f"{name}: {reason}")
        source += " + v1 evidence" if not fallbacks else f" (v1 fell back to v0: {'; '.join(fallbacks)})"
        return " and ".join(texts)[:_MAX_INPUT_CHARS], source

    if variant == "v2":
        mapped = [n for n in names if n in ATTACK_TECHNIQUES]
        names = [f"{n} (MITRE ATT&CK {ATTACK_TECHNIQUES[n]['id']} {ATTACK_TECHNIQUES[n]['name']})"
                 if n in ATTACK_TECHNIQUES else n for n in names]
        source += " + technique" if len(mapped) == len(names) else " + technique (not mapped for some)"
    return " and ".join(names), source

"""Template rules for the Frigate targets: the detection is built in code (``frigate_template``).

Unlike ``frigate_llm``, the detection here is ours: per attack, a generic list of what
the attack looks like in a web server log (ANCHORS), and only the entries **observed in
the target's events** go into the rule, with the observed values. The lists are about
the attack class, not about Frigate or the test files. The model only writes the text:
title, description, level and falsepositives come from one LLM rule for the same model
input when they are sensible (``llm_text_fields``), else from the defaults below.

    template_detection   the detection, the facts it rests on, or None and why
    llm_text_fields      the usable text fields of an LLM rule, and notes on the rest
    template_rule        the rule from both

All template rules are single-event rules: brute force and port scan are counting
attacks, but correlation rules are left for later (FRIGATE_PARSERS_PLAN.md, Phase 4).
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Optional

from sigmagen.logs.targets import _constant_params, _without_params
from sigmagen.validation.validator import VALID_LEVELS

# Brute force: a request to a login-like path answered with a failure status.
LOGIN_PATH_RE = re.compile(r"(?i)(?:^|/)(login|logon|signin|sign-in|auth|authenticate|session|token)(?:/|$)")
FAILURE_STATUSES = (401, 403, 422, 429)
# SQL injection: tokens of SQL in a query string (lower case; Sigma's contains ignores case).
SQL_TOKENS = ("union", "select", "information_schema", "sleep(", "benchmark(", "waitfor delay",
              "pg_sleep", "xp_cmdshell", "extractvalue(", "updatexml(", "@@version", "order by",
              "1=1", " and ", " or ", "--", "/*", "' or", "\" or")
# Web scanning: scanner user agents, methods browsers and APIs do not send, probe paths.
SCANNER_AGENTS = ("Nmap Scripting Engine", "masscan", "zgrab", "Nikto", "sqlmap", "gobuster",
                  "DirBuster", "wfuzz", "ffuf", "Nuclei", "WhatWeb", "Acunetix", "Nessus", "OpenVAS")
# OPTIONS is left out (browsers send it for CORS); PUT / DELETE / PATCH are API methods.
UNCOMMON_METHODS = ("PROPFIND", "TRACE", "TRACK", "DEBUG", "SEARCH", "MKCOL", "CONNECT")
PROBE_PATHS = ("/robots.txt", "/.git/", "/.env", "/HNAP1", "/nmaplowercheck", "/evox/about",
               "/sdk", "/server-status", "/.DS_Store", "/wp-login.php", "/phpmyadmin")
# File types the product does not serve: a request for one is a probe. Per product.
NOT_SERVED_SUFFIXES = {"frigate": (".jsp", ".php", ".asp", ".aspx", ".cgi")}

# Text defaults when the LLM rule has no usable one.
DEFAULTS = {
    "Brute Force Authentication": ("Failed login request to the {product} web interface",
                                   "A request to a login path answered with a failure status: one "
                                   "attempt of a password guessing attack (brute force).", "low"),
    "SQL Injection Payload": ("SQL injection in a query string to {product}",
                              "A request whose query string carries SQL keywords or syntax: an "
                              "attempt to inject SQL into the application.", "high"),
    "Port Scan": ("Web scanning of {product} (scanner agent, uncommon method or probe path)",
                  "A request sent by a scanner: a scanner user agent, a method browsers do not "
                  "send, or a path that probes for software the server does not run. Only HTTP "
                  "scanning shows in the web server log, not a port scan below it.", "medium"),
}
DEFAULT_FALSEPOSITIVES = {
    "Brute Force Authentication": ["A user mistyping a password"],
    "SQL Injection Payload": ["Search terms that contain SQL keywords"],
    "Port Scan": ["Authorised vulnerability scans"],
}
_WORD_RE = re.compile(r"[a-z]{3,}")


def _count(events: list[dict], test) -> int:
    return sum(1 for e in events if test(e))


def _brute_force(events: list[dict]) -> tuple[Optional[dict], list[str], Optional[str]]:
    hits = [e for e in events if LOGIN_PATH_RE.search(str(e.get("cs-uri-stem") or ""))
            and e.get("sc-status") in FAILURE_STATUSES]
    if not hits:
        return None, [], "no request to a login path answered with a failure status"
    methods = sorted({e["cs-method"] for e in hits if e.get("cs-method")})
    endings = sorted({"/" + str(e["cs-uri-stem"]).rstrip("/").rsplit("/", 1)[-1] for e in hits})
    statuses = sorted({e["sc-status"] for e in hits})
    selection = {"cs-uri-stem|endswith": endings if len(endings) > 1 else endings[0],
                 "sc-status": statuses if len(statuses) > 1 else statuses[0]}
    if methods:
        selection = {"cs-method": methods if len(methods) > 1 else methods[0], **selection}
    facts = [f"{', '.join(methods)} {', '.join(endings)} answered {', '.join(map(str, statuses))} "
             f"in {len(hits)} of {len(events)} events"]
    return {"selection": selection, "condition": "selection"}, facts, None


def _sql_injection(events: list[dict]) -> tuple[Optional[dict], list[str], Optional[str]]:
    queries = [str(e["cs-uri-query"]) for e in events if e.get("cs-uri-query")]
    constant = _constant_params(queries)
    varying = [_without_params(q, constant).lower() for q in queries]
    tokens = [t for t in SQL_TOKENS if any(t in v for v in varying)]
    # Injection probes without a SQL word (sqlmap's `((".,',())`, `'abc<'">def`): both quote kinds.
    quotes = [v for v in varying if "'" in v and '"' in v]
    if not tokens and not quotes:
        return None, [], "no SQL token or quote probe in the query strings"
    detection: dict = {}
    facts = []
    if tokens:
        detection["selection_sql"] = {"cs-uri-query|contains": tokens}
        n = _count(events, lambda e: any(t in str(e.get("cs-uri-query") or "").lower() for t in tokens))
        facts.append(f"SQL tokens {', '.join(repr(t) for t in tokens)} in the query of {n} of {len(events)} events")
    if quotes:
        detection["selection_quotes"] = {"cs-uri-query|contains|all": ["'", '"']}
        facts.append(f"both quote kinds in the query of {len(quotes)} of {len(events)} events")
    detection["condition"] = "1 of selection_*"
    return detection, facts, None


def _web_scan(events: list[dict], product: str) -> tuple[Optional[dict], list[str], Optional[str]]:
    agents = [a for a in SCANNER_AGENTS if any(a.lower() in str(e.get("cs-user-agent") or "").lower()
                                               for e in events)]
    methods = sorted({e["cs-method"] for e in events if e.get("cs-method") in UNCOMMON_METHODS})
    paths = [p for p in PROBE_PATHS if any(str(e.get("cs-uri-stem") or "").startswith(p) for e in events)]
    suffixes = [s for s in NOT_SERVED_SUFFIXES.get(product, ())
                if any(str(e.get("cs-uri-stem") or "").lower().endswith(s) for e in events)]
    detection: dict = {}
    facts = []
    if agents:
        detection["selection_agent"] = {"cs-user-agent|contains": agents}
        facts.append(f"scanner agent {', '.join(agents)} in "
                     f"{_count(events, lambda e: any(a.lower() in str(e.get('cs-user-agent') or '').lower() for a in agents))} events")
    if methods:
        detection["selection_method"] = {"cs-method": methods}
        facts.append(f"methods {', '.join(methods)} in "
                     f"{_count(events, lambda e: e.get('cs-method') in methods)} events")
    probes = {}
    if paths:
        probes["cs-uri-stem|startswith"] = paths
    if suffixes:
        probes["cs-uri-stem|endswith"] = suffixes
    for key, values in probes.items():
        detection[f"selection_probe_{'path' if 'start' in key else 'type'}"] = {key: values}
    if probes:
        facts.append(f"probe paths {', '.join(paths + ['*' + s for s in suffixes])}")
    if not detection:
        return None, [], "no scanner agent, uncommon method or probe path"
    detection["condition"] = "1 of selection_*"
    return detection, facts, None


def _app_errors(events: list[dict]) -> tuple[Optional[dict], list[str], Optional[str]]:
    errors = [e for e in events if e.get("log_level") in ("error", "warning", "critical")
              and e.get("logger") and e.get("message")]
    if not errors:
        return None, [], "no error or warning line of the application in the attack window"
    (logger, message), n = Counter((e["logger"], re.sub(r"\d+", "", e["message"]).strip())
                                   for e in errors).most_common(1)[0]
    message = re.split(r"\s{2,}|\d", message)[0].strip() or message
    facts = [f"{logger} '{message}' in {n} of {len(events)} events"]
    return {"selection": {"logger": logger, "message|contains": message}, "condition": "selection"}, facts, None


# DPI attack name -> log type -> builder of the detection from the target's events.
ANCHORS = {
    "Brute Force Authentication": {"nginx_access": _brute_force, "frigate_app": _app_errors},
    "SQL Injection Payload": {"nginx_access": _sql_injection, "frigate_app": _app_errors},
    "Port Scan": {"nginx_access": lambda events: _web_scan(events, "frigate")},
}


def template_detection(attack: str, log_type: str,
                       events: list[dict]) -> tuple[Optional[dict], list[str], Optional[str]]:
    """The template's detection for the attack's events in this log type, the facts
    it rests on, and why there is none (detection None)."""
    builder = ANCHORS.get(attack, {}).get(log_type)
    if builder is None:
        return None, [], f"no template for {attack} in {log_type}"
    return builder(events)


def _one_line(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    return re.sub(r"\s+", " ", value).strip() or None


def _topic_words(target: dict) -> set[str]:
    names = [target["attack"], *(t["name"] for t in target.get("techniques", []))]
    return set(_WORD_RE.findall(" ".join(names).lower())) - {"the", "and", "via"}


def _on_topic(text: str, target: dict) -> bool:
    """A word of the text starts with a word of the attack or technique name (scanning: scan)."""
    topic = _topic_words(target)
    return any(w.startswith(t) for w in _WORD_RE.findall(text.lower()) for t in topic)


def llm_text_fields(parsed: dict, target: dict) -> tuple[dict, list[str]]:
    """
    The text fields of an LLM rule that can go into the template: ``title`` (8-120
    characters, a word of the attack or technique name), ``description`` (at least 15
    characters; on topic, unless the title was kept), ``level`` (a Sigma level) and
    ``falsepositives`` (1-5 short strings). Returns {field: value} and why the others
    were not used.
    """
    kept: dict = {}
    notes: list[str] = []
    title = _one_line(parsed.get("title"))
    if title and 8 <= len(title) <= 120 and _on_topic(title, target):
        kept["title"] = title
    else:
        notes.append(f"llm title not used: {title!r}")
    description = _one_line(parsed.get("description"))
    if description and len(description) >= 15 and ("title" in kept or _on_topic(description, target)):
        kept["description"] = (description[:400].rsplit(" ", 1)[0] + "...") if len(description) > 400 else description
    else:
        notes.append("llm description not used")
    level = str(parsed.get("level") or "").lower()
    if level in VALID_LEVELS:
        kept["level"] = level
    else:
        notes.append(f"llm level not used: {parsed.get('level')!r}")
    fps = parsed.get("falsepositives")
    fps = [fp for fp in (_one_line(f) for f in fps) if fp and len(fp) <= 120] if isinstance(fps, list) else []
    if 1 <= len(fps) <= 5 and fps != ["Unknown"]:
        kept["falsepositives"] = fps
    else:
        notes.append("llm falsepositives not used")
    return kept, notes


def template_rule(target: dict, detection: dict, facts: list[str],
                  llm_fields: Optional[dict] = None) -> tuple[dict, dict]:
    """The template rule (header fields are set later, as for every rule) and where each
    text field came from ({"title": "llm" | "code", ...})."""
    llm_fields = llm_fields or {}
    product = target["logsource"].get("product", "the server")
    title, description, level = DEFAULTS[target["attack"]]
    text = {
        "title": llm_fields.get("title") or title.format(product=product),
        "description": llm_fields.get("description") or description,
        "level": llm_fields.get("level") or level,
        "falsepositives": llm_fields.get("falsepositives") or list(DEFAULT_FALSEPOSITIVES[target["attack"]]),
    }
    sources = {k: ("llm" if k in llm_fields else "code") for k in text}
    sources["detection"] = "code"
    rule = {
        "title": text["title"],
        "description": f"{text['description']} Detection built in code from the observed events: "
                       f"{'; '.join(facts)}.",
        "logsource": dict(target["logsource"]),
        "detection": detection,
        "falsepositives": text["falsepositives"],
        "level": text["level"],
    }
    return rule, sources

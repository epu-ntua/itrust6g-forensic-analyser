"""Rules from the Frigate container log, for ``POST /generate/weblog`` (api/app.py).

The log is parsed by ``sigmagen.logs`` (one parser per program, see
sigmagen/docs/frigate_parsers.md), and ``sigmagen.logs.targets`` builds one target
per correlator indicator and log type: the attack, the log type's logsource and
fields, statistics of the observed values, and the model input. Here:

    repair_rule_text      fixes, before parsing, YAML lines the model writes in a
                          broken shape (SQL-like ``- 'cs-method' = 'GET'``)
    constrain_llm_rule    holds an LLM-written rule to the target: its logsource,
                          and only field names the log type's events have; also
                          repairs shapes known to be wrong (field conditions written
                          as keyword strings, ``|all`` with one value)

The repairs are mechanical (error catalogue #19, #22 in sigmagen_model_changes.md):
they never look at the events, so the detection stays the model's.
"""
from __future__ import annotations

import re

import yaml

# Field names the model tends to use for ours (lower case) -> ours. Applied only when
# the target is a field of the target's log type.
FIELD_ALIASES: dict[str, str] = {
    "c-useragent": "cs-user-agent", "cs-useragent": "cs-user-agent", "useragent": "cs-user-agent",
    "user-agent": "cs-user-agent", "user_agent": "cs-user-agent", "http_user_agent": "cs-user-agent",
    "cs(user-agent)": "cs-user-agent",
    "cs-uri": "c-uri", "uri": "c-uri", "url": "c-uri", "c-url": "c-uri", "request_url": "c-uri",
    "cs-uri-path": "cs-uri-stem", "uri_path": "cs-uri-stem", "url_path": "cs-uri-stem",
    "path": "cs-uri-stem", "uri-query": "cs-uri-query", "c-uri-query": "cs-uri-query",
    "query": "cs-uri-query",
    "method": "cs-method", "http_method": "cs-method", "request_method": "cs-method",
    "status": "sc-status", "status_code": "sc-status", "sc_status": "sc-status",
    "http_status": "sc-status", "response_code": "sc-status",
    "src_ip": "c-ip", "client_ip": "c-ip", "clientip": "c-ip", "sourceip": "c-ip",
    "remote_addr": "remote-addr", "referer": "cs-referer", "cs(referer)": "cs-referer",
    "username": "db_username", "user": "db_username",
    "level": "log_level", "loglevel": "log_level", "msg": "message",
}
_NOT_SELECTIONS = ("condition", "timeframe")
# A list item written as SQL, `- 'cs-method' = 'GET'`: a YAML parse error (catalogue #22).
_SQL_ITEM_RE = re.compile(r"""^(?P<lead>\s*-\s+)(?P<q>['"]?)(?P<key>[A-Za-z][\w()-]*(?:\|\w+)*)(?P=q)\s*==?\s*(?P<value>\S.*?)\s*$""",
                          re.MULTILINE)
# A keyword string that is a field condition, 'cs-method|contains: "GET"' (catalogue #22).
_FIELD_STRING_RE = re.compile(r"""^\s*(?P<q>['"]?)(?P<key>[A-Za-z][\w()-]*(?:\|\w+)*)(?P=q)\s*(?::|==?)\s*(?P<value>\S.*?)\s*$""")


def repair_rule_text(text: str) -> tuple[str, list[str]]:
    """The model's YAML with SQL-like list items (``- 'cs-method' = 'GET'``) rewritten
    as field items (``- cs-method: 'GET'``), and what was changed."""
    changed: list[str] = []

    def item(m: re.Match) -> str:
        changed.append(f"item {m.group(0).strip()} -> {m.group('key')}: {m.group('value')}")
        return f"{m.group('lead')}{m.group('key')}: {m.group('value')}"

    return _SQL_ITEM_RE.sub(item, text), changed


def _scalar(text: str):
    """A value as YAML reads it ('"GET"' -> GET, 200 -> 200); the text itself if it does not parse."""
    try:
        value = yaml.safe_load(text)
    except yaml.YAMLError:
        return text
    return value if isinstance(value, (str, int, float, list)) else text


def constrain_llm_rule(parsed: dict, target: dict) -> tuple[dict, list[str], list[str]]:
    """
    Hold an LLM rule to the target's events: the logsource is set to the target's;
    detection field names the model is known to use for ours are renamed
    (FIELD_ALIASES); any other field not in the log type's events is an error, since
    the rule could never match. Mechanical repairs, listed in what was changed:
    a keyword string of a selection list that is a condition on one of our fields
    (``'cs-method|contains: "GET"'``) becomes that field item (a list of field items
    is an OR, as Sigma reads a list); ``|all`` on fewer than two values is dropped
    (rsigma refuses it). Other keyword (list of values) selections are kept.

    Returns the rule, what was changed and the errors.
    """
    rule = dict(parsed)
    changed: list[str] = []
    errors: list[str] = []
    allowed = set(target["fields"])
    if rule.get("logsource") != target["logsource"]:
        rule["logsource"] = dict(target["logsource"])
        changed.append("logsource")

    def resolve(name: str):
        return name if name in allowed else FIELD_ALIASES.get(name.lower())

    def fix(mapping: dict) -> dict:
        out = {}
        for key, value in mapping.items():
            name, sep, modifiers = str(key).partition("|")
            target_name = resolve(name)
            if target_name not in allowed:
                errors.append(f"field '{name}' is not in the Frigate {target['log_type']} events")
                target_name = name
            elif target_name != name:
                changed.append(f"field {name} -> {target_name}")
            mods = modifiers.split("|") if modifiers else []
            if "all" in mods and not (isinstance(value, list) and len(value) > 1):
                mods.remove("all")
                changed.append(f"field {target_name}: |all on one value dropped")
            out["|".join([target_name, *mods])] = value
        return out

    def field_string(item):
        """A keyword string that is a condition on one of our fields, as a field item; else None."""
        m = _FIELD_STRING_RE.match(item) if isinstance(item, str) else None
        if not m or resolve(m.group("key").partition("|")[0]) not in allowed:
            return None
        changed.append(f"keyword {item!r} -> field item")
        return {m.group("key"): _scalar(m.group("value"))}

    detection = rule.get("detection")
    if isinstance(detection, dict):
        detection = dict(detection)
        for key, value in detection.items():
            if key in _NOT_SELECTIONS:
                continue
            if isinstance(value, dict):
                detection[key] = fix(value)
            elif isinstance(value, list):
                items = [field_string(v) or v for v in value]
                detection[key] = [fix(v) if isinstance(v, dict) else v for v in items]
        rule["detection"] = detection
    return rule, changed, errors

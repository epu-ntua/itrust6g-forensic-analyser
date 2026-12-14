"""Tests for the template rules (api/templates.py): detection from code, text from the LLM."""
from __future__ import annotations

from urllib.parse import quote

from sigmagen.api.templates import llm_text_fields, template_detection, template_rule
from sigmagen.logs import parse_line
from sigmagen.logs.common import PARSER_BY_TYPE, fields_of

ATTACKER = "10.244.52.64"


def _access(second: int = 0, method: str = "GET", uri: str = "/", status: int = 200,
            agent: str = "curl/8.18.0") -> dict:
    return parse_line(f"2026-09-25T12:11:{second:02d}.000000000Z 2026-09-25 12:11:{second:02d}.0  "
                      f'{ATTACKER} - - [25/Sep/2026:12:11:{second:02d} +0000] "{method} {uri} HTTP/1.1" '
                      f'{status} 26 "-" "{agent}" "-"')


def _target(attack: str, log_type: str = "nginx_access") -> dict:
    return {"id": f"indicator--1#{log_type}", "attack": attack, "log_type": log_type,
            "techniques": [{"id": "T1046", "name": "Network Service Discovery", "tactic": "discovery"}],
            "logsource": dict(PARSER_BY_TYPE[log_type].logsource), "fields": fields_of(log_type)}


def test_brute_force_uses_the_observed_login_path_and_failure_statuses():
    events = [_access(s, "POST", "/api/login", 401) for s in range(5)] + [_access(9, "POST", "/api/login", 200)]
    detection, facts, reason = template_detection("Brute Force Authentication", "nginx_access", events)
    assert detection == {"selection": {"cs-method": "POST", "cs-uri-stem|endswith": "/login", "sc-status": 401},
                         "condition": "selection"}
    assert reason is None and "5 of 6 events" in facts[0]
    detection, _, reason = template_detection("Brute Force Authentication", "nginx_access",
                                              [_access(0, "GET", "/api/events", 401)])
    assert detection is None and reason.startswith("no request to a login path")


def test_sql_injection_takes_the_tokens_and_quote_probes_it_sees():
    queries = ["cameras=front&limit=10", "cameras=front" + quote("' UNION ALL SELECT 1--") + "&limit=10",
               "cameras=front" + quote("((\".,',())") + "&limit=10"]
    events = [_access(i, uri=f"/api/events?{q}") for i, q in enumerate(queries)]
    detection, facts, _ = template_detection("SQL Injection Payload", "nginx_access", events)
    assert detection["selection_sql"] == {"cs-uri-query|contains": ["union", "select", "--"]}
    assert detection["selection_quotes"] == {"cs-uri-query|contains|all": ["'", '"']}
    assert detection["condition"] == "1 of selection_*"
    detection, _, reason = template_detection("SQL Injection Payload", "nginx_access",
                                              [_access(0, uri="/api/events?cameras=front")])
    assert detection is None and reason == "no SQL token or quote probe in the query strings"


def test_web_scan_keeps_only_what_was_observed():
    nmap = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
    events = [_access(0, agent=nmap), _access(1, "PROPFIND"), _access(2, "OPTIONS"),
              _access(3, uri="/robots.txt"), _access(4, uri="/dfshealth.jsp")]
    detection, _, _ = template_detection("Port Scan", "nginx_access", events)
    assert detection == {
        "selection_agent": {"cs-user-agent|contains": ["Nmap Scripting Engine"]},
        "selection_method": {"cs-method": ["PROPFIND"]},              # OPTIONS left out (CORS)
        "selection_probe_path": {"cs-uri-stem|startswith": ["/robots.txt"]},
        "selection_probe_type": {"cs-uri-stem|endswith": [".jsp"]},
        "condition": "1 of selection_*"}
    detection, _, reason = template_detection("Port Scan", "nginx_access", [_access(0, "OPTIONS")])
    assert detection is None and reason


def test_no_template_for_an_attack_or_log_type_without_anchor():
    assert template_detection("Slowloris Header Exhaustion", "nginx_access", [_access()])[2] == \
        "no template for Slowloris Header Exhaustion in nginx_access"


def test_llm_text_fields_kept_or_dropped():
    target = _target("Port Scan")
    kept, notes = llm_text_fields({"title": "Frigate HTTP Scanning With Nmap", "level": "High",
                                   "description": "Detects scanning of the web interface.",
                                   "falsepositives": ["Unknown"]}, target)
    assert kept == {"title": "Frigate HTTP Scanning With Nmap",            # scanning: scan
                    "description": "Detects scanning of the web interface.", "level": "high"}
    assert notes == ["llm falsepositives not used"]
    kept, notes = llm_text_fields({"title": "Potential Privilege Escalation Via PowerShell",
                                   "level": "severe"}, target)
    assert kept == {} and len(notes) == 4


def test_template_rule_records_where_each_field_came_from():
    detection = {"selection": {"cs-method": "POST"}, "condition": "selection"}
    rule, sources = template_rule(_target("Brute Force Authentication"), detection, ["POST in 5 of 5 events"],
                                  {"title": "Frigate Login Brute Force"})
    assert rule["title"] == "Frigate Login Brute Force" and rule["level"] == "low"
    assert rule["description"].endswith("observed events: POST in 5 of 5 events.")
    assert sources == {"title": "llm", "description": "code", "level": "code",
                       "falsepositives": "code", "detection": "code"}

"""Tests for the Frigate targets (sigmagen/logs/targets.py): events, statistics, model input."""
from __future__ import annotations

from urllib.parse import quote

from sigmagen.logs import parse_line
from sigmagen.logs.targets import (
    MAX_INPUT_CHARS,
    attack_window,
    build_targets,
    correlation_max,
    field_stats,
    parse_time,
)

ATTACKER = "10.244.52.64"


def _access(second: int, ip: str = ATTACKER, uri: str = "/api/login", status: int = 401,
            minute: int = 11) -> dict:
    line = (f"2026-09-25T12:{minute:02d}:{second:02d}.000000000Z 2026-09-25 12:{minute:02d}:{second:02d}.0  "
            f'{ip} - - [25/Sep/2026:12:{minute:02d}:{second:02d} +0000] "GET {uri} HTTP/1.1" {status} 26 '
            f'"-" "curl/8.18.0" "-"')
    return parse_line(line)


def _app(minute: int, message: str = "Error parsing jwt: Invalid JSON Web Signature") -> dict:
    return parse_line(f"2026-09-25T12:{minute:02d}:00.000000000Z 2026-09-25 12:{minute:02d}:00.0  "
                      f"[2026-09-25 12:{minute:02d}:00] frigate.api.auth ERROR : {message}")


def _indicator(attack: str, ip: str = ATTACKER) -> dict:
    return {"type": "indicator", "id": "indicator--1", "pattern": f"[ipv4-addr:value = '{ip}']",
            "name": f"Forensic Trace via DPI: {attack}"}


def _dpi(attack: str, minute: int = 11, ip: str = ATTACKER, duration: float = 60) -> list[dict]:
    return [{"timestamp": f"2026-09-25T12:{minute:02d}:00.123456789+00:00", "src_ip": ip,
             "attack_type": f"DPI: {attack}", "dpi_evidence": {"duration_seconds": duration}}]


def test_parse_time_accepts_nanoseconds_and_z():
    assert parse_time("2026-09-25T12:11:00.123456789+00:00").microsecond == 123456
    assert parse_time("2026-09-25T12:11:00Z").tzinfo is not None
    assert parse_time("2026-09-25T12:11:00").tzinfo is not None          # naive = UTC
    assert parse_time("not a time") is None


def test_attack_window_spans_the_dpi_events_plus_padding():
    start, end = attack_window(ATTACKER, _dpi("Brute Force Authentication", duration=120))
    assert (start.minute, end.minute) == (6, 18)                        # 12:11 - 5m, 12:13 + 5m
    assert attack_window("10.0.0.9", _dpi("Brute Force Authentication")) is None


def test_brute_force_targets_nginx_by_ip_and_app_by_window():
    events = ([_access(s) for s in range(30)] + [_access(0, ip="10.244.9.9", status=200)]
              + [_app(12), _app(40)])
    targets, skipped = build_targets(_indicator("Brute Force Authentication"),
                                     _dpi("Brute Force Authentication"), events)
    by_type = {t["log_type"]: t for t in targets}
    assert set(by_type) == {"nginx_access", "frigate_app"} and skipped == []

    nginx = by_type["nginx_access"]
    assert nginx["events"] == 30                                        # only the attacker's
    assert nginx["stats"]["sc-status"]["top"] == [(401, 30)]
    assert nginx["correlation"] == {"type": "event_count", "group-by": ["c-ip"], "timespan": "5m",
                                    "observed_max": 30}
    assert nginx["techniques"][0]["id"] == "T1110"
    text = nginx["model_input"]
    assert text.startswith("Brute Force Authentication (T1110 Brute Force) against Frigate, in the "
                           "Frigate nginx access log (logsource category webserver, product frigate).")
    assert "sc-status 401 (30)" in text and "observed at most 30 events" in text
    assert ATTACKER not in text and ": " not in text and len(text) <= MAX_INPUT_CHARS

    app = by_type["frigate_app"]
    assert app["events"] == 1 and app["correlation"] is None            # no c-ip in the app log
    assert app["window"] is not None
    assert "message Error parsing jwt Invalid JSON Web Signature (1)" in app["model_input"]


def test_a_log_type_without_events_of_the_attack_is_skipped():
    targets, skipped = build_targets(_indicator("SQL Injection Payload"), _dpi("SQL Injection Payload"),
                                     [_access(0)] + [_app(40)])
    assert [t["log_type"] for t in targets] == ["nginx_access"]
    assert skipped == [{"indicator_id": "indicator--1", "log_type": "frigate_app",
                        "reason": "no frigate_app events in the attack window"}]
    targets, skipped = build_targets(_indicator("SQL Injection Payload", "10.0.0.9"), [], [_access(0)])
    assert targets == [] and {s["reason"] for s in skipped} == {
        "no nginx_access events of 10.0.0.9", "no frigate_app events in the log"}


def test_attacks_without_frigate_log_types_or_without_name():
    targets, skipped = build_targets(_indicator("DNS Tunneling"), [], [_access(0)])
    assert targets == [] and "has no Frigate log types" in skipped[0]["reason"]
    targets, skipped = build_targets({"id": "indicator--9", "pattern": "", "name": "x"}, [], [_access(0)])
    assert skipped[0]["reason"] == "the indicator has no DPI attack name"


def test_port_scan_counts_distinct_uris_per_client_within_the_timespan():
    events = [_access(s, uri=f"/probe{s}.jsp", status=404) for s in range(20)]
    events += [_access(0, uri=f"/late{n}", minute=30) for n in range(3)]   # 19 minutes later
    (target,), _ = build_targets(_indicator("Port Scan"), _dpi("Port Scan"), events)
    assert target["correlation"]["type"] == "value_count" and target["correlation"]["observed_max"] == 20
    assert "value_count of c-uri grouped by c-ip within 5m, observed at most 20 distinct values" \
        in target["model_input"]


def test_correlation_max_slides_over_the_timespan():
    events = [_access(s) for s in (0, 10, 20)] + [_access(0, minute=20)]
    assert correlation_max(events, {"type": "event_count", "group-by": ["c-ip"], "timespan": "1m"}) == 3


def test_grouped_values_ignore_digits_and_constant_query_parameters_are_set_aside():
    events = [_access(s, uri=f"/api/events?cameras=front{quote(p)}&labels=person&limit=10")
              for s, p in enumerate(["", "", "' AND 1565=3152 AND 'a'='a", "' AND 6299=3312 AND 'b'='b"])]
    stats = field_stats(events, ("cs-uri-stem", "cs-uri-query"))
    assert stats["cs-uri-stem"] == {"distinct": 1, "top": [("/api/events", 4)], "common_prefix": "",
                                    "constant_params": []}
    query = stats["cs-uri-query"]
    assert query["constant_params"] == ["labels=person", "limit=10"]
    assert query["top"][0] == ("cameras=front", 2)
    assert query["distinct"] == 3                                       # the two payloads differ by more than digits


def test_long_inputs_are_shortened_without_cutting_a_value():
    events = [_access(s, uri=f"/{'x' * 50}{s}?{'q' * 50}={s}", status=400 + s) for s in range(40)]
    (target,), _ = build_targets(_indicator("Port Scan"), _dpi("Port Scan"), events)
    text = target["model_input"]
    assert len(text) <= MAX_INPUT_CHARS
    assert text.endswith("distinct values.")                            # the correlation is never cut


def test_slow_http_dos_targets_the_attackers_nginx_lines_without_correlation():
    events = [_access(s, uri="/", status=400) for s in range(10)] + [_access(0, ip="127.0.0.1", status=400)]
    (target,), _ = build_targets(_indicator("Slowloris Header Exhaustion"),
                                 _dpi("Slowloris Header Exhaustion"), events)
    assert (target["log_type"], target["events"], target["correlation"]) == ("nginx_access", 10, None)
    assert target["techniques"][0]["id"] == "T1499.003"

"""Tests for the Frigate log parsers (sigmagen/logs), with lines from real Frigate container logs."""
from __future__ import annotations

import json

from sigmagen.logs import LOG_TYPES, fields_of, parse_frigate_log, parse_line, write_events
from sigmagen.logs.base import COMMON_FIELDS

_K8S = "2026-10-21T11:06:17.587865263Z 2026-10-21 11:06:17.587638185  "
_TS = "2026-10-21T11:06:17.587865+00:00"

ACCESS = (f'{_K8S}10.244.78.155 - - [21/Oct/2026:11:06:17 +0000] "POST /api/login HTTP/1.1" 422 175 '
          f'"-" "Mozilla/5.0 (Hydra)" "10.244.52.64" request_time="0.002" upstream_response_time="0.002"')
EMPTY_REQUEST = f'{_K8S}127.0.0.1 - - [21/Oct/2026:11:06:17 +0000] "" 400 0 "-" "-" "-"'
SQLI = (f'{_K8S}172.20.0.1 - - [21/Oct/2026:12:03:51 +0000] "GET /api/events?limit=10&vuCD=5937%20AND%201%3D1 '
        f'HTTP/1.1" 200 2 "-" "sqlmap/1.9#stable (https://sqlmap.org)" "-"')
NGINX_ERROR = (f'{_K8S}2026/10/21 11:06:20 [error] 242#242: *2 connect() failed (111: Connection refused) while '
               f'connecting to upstream, client: 127.0.0.1, server: , request: "GET /api/version HTTP/1.1", '
               f'subrequest: "/auth", upstream: "http://127.0.0.1:5001/auth", host: "127.0.0.1:5000"')
APP = (f'{_K8S}[2026-10-21 12:06:00] frigate.api.auth               ERROR   : '
       f'Error parsing jwt: Invalid JSON Web Signature')
LOOKUP = (f'{_K8S}[2026-09-25 13:11:00] peewee                         DEBUG   : '
          f'(\'SELECT "t1"."username", "t1"."role" FROM "user" AS "t1" WHERE ("t1"."username" = ?) '
          f'LIMIT ? OFFSET ?\', ["admin\' OR 1=1--", 1, 0])')
GO2RTC = f"{_K8S}11:06:17.637 INF go2rtc platform=linux/amd64 revision=fa580c5 version=1.9.9"
GO2RTC_MODULE = f"{_K8S}11:06:17.640 INF [rtsp] listen addr=:8554"
S6_STARTING = "2026-10-21T11:06:15.998087055Z s6-rc: info: service go2rtc-log: starting"
S6_STARTED = "2026-10-21T11:06:16.000891640Z s6-rc: info: service go2rtc-log successfully started"
S6_SCRIPT = f"{_K8S}[INFO] Starting NGINX..."
TENSORFLOW = f"{_K8S}INFO: Created TensorFlow Lite XNNPACK delegate for CPU."


def test_access_line():
    event = parse_line(ACCESS)
    assert event == {
        "timestamp": _TS, "log_type": "nginx_access", "source": "frigate",
        "c-ip": "10.244.52.64", "remote-addr": "10.244.78.155",        # X-Forwarded-For, not the ingress
        "cs-method": "POST", "c-uri": "/api/login", "cs-uri-stem": "/api/login", "cs-version": "HTTP/1.1",
        "sc-status": 422, "sc-bytes": 175, "cs-referer": "-", "cs-user-agent": "Mozilla/5.0 (Hydra)",
        "cs-x-forwarded-for": "10.244.52.64", "request-time": 0.002, "upstream-time": 0.002, "_raw": ACCESS,
    }


def test_empty_request_has_no_request_fields():
    event = parse_line(EMPTY_REQUEST)
    assert event["log_type"] == "nginx_access" and event["sc-status"] == 400 and event["c-ip"] == "127.0.0.1"
    assert not {"cs-method", "c-uri", "cs-uri-stem", "cs-version"} & set(event)


def test_query_is_decoded_and_uri_kept_as_sent():
    event = parse_line(SQLI)
    assert event["cs-uri-query"] == "limit=10&vuCD=5937 AND 1=1"
    assert event["c-uri"] == "/api/events?limit=10&vuCD=5937%20AND%201%3D1"
    assert event["cs-uri-stem"] == "/api/events"


def test_nginx_error_line():
    event = parse_line(NGINX_ERROR)
    assert event["log_type"] == "nginx_error" and event["log_level"] == "error"
    assert event["message"] == "connect() failed (111: Connection refused) while connecting to upstream"
    assert (event["c-ip"], event["cs-method"], event["c-uri"]) == ("127.0.0.1", "GET", "/api/version")
    assert event["cs-host"] == "127.0.0.1:5000" and event["upstream"] == "http://127.0.0.1:5001/auth"


def test_app_line():
    event = parse_line(APP)
    assert event["log_type"] == "frigate_app"
    assert (event["logger"], event["log_level"]) == ("frigate.api.auth", "error")
    assert event["message"] == "Error parsing jwt: Invalid JSON Web Signature"
    assert "db_username" not in event


def test_app_user_lookup_has_the_username():
    assert parse_line(LOOKUP)["db_username"] == "admin' OR 1=1--"


def test_go2rtc_lines():
    event = parse_line(GO2RTC)
    assert event["log_type"] == "go2rtc" and event["log_level"] == "info" and "module" not in event
    assert event["message"] == "go2rtc"
    assert (event["kv_platform"], event["kv_version"]) == ("linux/amd64", "1.9.9")
    event = parse_line(GO2RTC_MODULE)
    assert (event["module"], event["message"], event["kv_addr"]) == ("rtsp", "listen", ":8554")


def test_s6_lines():
    starting, started, script = parse_line(S6_STARTING), parse_line(S6_STARTED), parse_line(S6_SCRIPT)
    assert starting["log_type"] == started["log_type"] == script["log_type"] == "s6"
    assert (starting["program"], starting["service"], starting["action"]) == ("s6-rc", "go2rtc-log", "starting")
    assert (started["service"], started["action"]) == ("go2rtc-log", "started")
    assert starting["timestamp"] == "2026-10-21T11:06:15.998087+00:00"   # k8s prefix only
    assert script["message"] == "Starting NGINX..." and "service" not in script


def test_unrecognised_line():
    assert parse_line(TENSORFLOW) is None


def test_line_without_prefix_keeps_its_own_or_the_row_time():
    line = ACCESS.removeprefix(_K8S)
    assert parse_line(line)["timestamp"] == "2026-10-21T11:06:17+00:00"
    assert parse_line(GO2RTC.removeprefix(_K8S), "2026-10-21T11:06:17Z")["timestamp"] == "2026-10-21T11:06:17Z"


def test_events_only_have_their_log_types_fields():
    for line in (ACCESS, NGINX_ERROR, APP, LOOKUP, GO2RTC_MODULE, S6_STARTED, S6_SCRIPT):
        event = parse_line(line)
        extra = {f for f in set(event) - set(fields_of(event["log_type"])) if not f.startswith("kv_")}
        assert not extra, (event["log_type"], extra)
    assert set(LOG_TYPES) == {"nginx_access", "nginx_error", "frigate_app", "go2rtc", "s6"}
    assert all(fields_of(t)[:len(COMMON_FIELDS)] == COMMON_FIELDS for t in LOG_TYPES)


def test_parse_file_and_write_one_file_per_log_type(tmp_path):
    log = tmp_path / "frigate-logs.txt"
    log.write_text("\n".join([S6_STARTING, ACCESS, "", TENSORFLOW, APP, GO2RTC, EMPTY_REQUEST]) + "\n")
    parsed = parse_frigate_log(log)
    assert [e["log_type"] for e in parsed["events"]] == ["s6", "nginx_access", "frigate_app", "go2rtc",
                                                          "nginx_access"]
    assert parsed["unparsed"] == [TENSORFLOW]                         # blank line left out

    written = write_events(parsed["events"], tmp_path / "out", "extra_files_frigate-logs")
    assert sorted(written) == ["frigate_app", "go2rtc", "nginx_access", "s6"]
    assert written["nginx_access"].name == "extra_files_frigate-logs_nginx_access_events.jsonl"
    lines = written["nginx_access"].read_text().splitlines()
    assert [json.loads(line)["sc-status"] for line in lines] == [422, 400]


def test_siem_rows(tmp_path):
    rows = tmp_path / "frigate.json"
    rows.write_text(json.dumps([{"_time": "2026-10-21T12:06:00Z", "pod_name": "frigate-0", "_raw": APP}]))
    (event,) = parse_frigate_log(rows)["events"]
    assert event["log_type"] == "frigate_app" and event["_raw"] == APP


# --- ECS mapping and documentation (sigmagen/logs/fields.py, sigmagen/docs/frigate_parsers.md)

def test_every_parser_field_has_an_ecs_field():
    from sigmagen.logs.fields import FIELD_MAP_ECS, ecs_field
    for log_type in LOG_TYPES:
        assert set(FIELD_MAP_ECS[log_type]) == set(fields_of(log_type)) - set(COMMON_FIELDS), log_type
        for field in fields_of(log_type):
            assert ecs_field(log_type, field)
    assert ecs_field("go2rtc", "kv_addr") == "frigate.go2rtc.addr"


def test_document_has_every_pattern_and_field():
    from pathlib import Path

    from sigmagen.logs import PARSER_BY_TYPE, frigate_app, go2rtc, nginx, s6
    doc = (Path(__file__).parents[1] / "docs" / "frigate_parsers.md").read_text(encoding="utf-8")
    for module in (nginx, frigate_app, go2rtc, s6):
        for name, value in vars(module).items():
            if name.endswith("_RE"):
                assert value.pattern in doc, (module.__name__, name)
    for log_type, parser in PARSER_BY_TYPE.items():
        assert f"`{log_type}`" in doc
        for field in parser.fields:
            assert f"`{field}`" in doc, (log_type, field)


# --- X-Forwarded-For, SIEM row time and pod, Frigate version

def test_x_forwarded_for_is_kept_and_ipv6_clients_are_read():
    event = parse_line(ACCESS)
    assert event["cs-x-forwarded-for"] == event["c-ip"]
    line = '2001:db8::5 - - [21/Oct/2026:11:06:17 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8" "2001:db8::9, 10.0.0.1"'
    event = parse_line(line)
    assert event["c-ip"] == "2001:db8::9" and event["remote-addr"] == "2001:db8::5"
    assert event["cs-x-forwarded-for"] == "2001:db8::9, 10.0.0.1"
    no_header = '10.0.0.2 - - [21/Oct/2026:11:06:17 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8" "-"'
    event = parse_line(no_header)
    assert "cs-x-forwarded-for" not in event and event["c-ip"] == "10.0.0.2"


def test_siem_row_time_comes_before_the_lines_own_time(tmp_path):
    rows = tmp_path / "frigate.json"
    app_without_prefix = APP.removeprefix(_K8S)
    rows.write_text(json.dumps([
        {"_time": "2026-10-21T11:06:00Z", "pod_name": "frigate-0", "_raw": app_without_prefix},
        {"_time": "2026-10-21T11:07:00Z", "pod_name": "frigate-0", "_raw": APP},
        {"_time": 1761044820, "_raw": app_without_prefix},
    ]))
    first, second, third = parse_frigate_log(rows)["events"]
    assert first["timestamp"] == "2026-10-21T11:06:00Z"            # row time, not the zoneless own time
    assert second["timestamp"] != "2026-10-21T11:07:00Z"           # the k8s prefix still wins
    assert first["pod_name"] == second["pod_name"] == "frigate-0"
    assert "pod_name" not in third                                 # no pod in the row
    assert third["timestamp"] == parse_line(app_without_prefix)["timestamp"]   # non-text _time ignored
    assert list(first)[-1] == "_raw"


def test_frigate_version():
    line = "[2026-10-21 11:06:17] frigate.app                    INFO    : Starting Frigate (0.16.1-e664cb2)"
    assert parse_line(line)["app_version"] == "0.16.1-e664cb2"
    assert "app_version" not in parse_line(APP)


def test_row_fields_have_an_ecs_field():
    from sigmagen.logs.base import ROW_FIELDS
    from sigmagen.logs.fields import ecs_field
    assert ecs_field("nginx_access", "pod_name") == "orchestrator.resource.name"
    assert ROW_FIELDS == ("pod_name",)

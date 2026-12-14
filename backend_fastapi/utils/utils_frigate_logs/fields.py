"""Field mapping of the Frigate log events to the Elastic Common Schema (ECS).

What a SIEM that stores ECS needs to run the rules on its own fields: every field a
parser sets -> the ECS field holding the same information (a pySigma processing
pipeline or the SIEM's own field mapping can be built from it). Fields ECS has no
place for go under the custom ``frigate.*`` namespace. Documented, with the value
differences (VALUE_NOTES), in sigmagen/docs/frigate_parsers.md.
"""
from __future__ import annotations

from utils.utils_frigate_logs.base import COMMON_FIELDS, ROW_FIELDS

COMMON_ECS: dict[str, str] = {
    "timestamp": "@timestamp",
    "log_type": "event.dataset",      # value frigate.<log_type>
    "source": "event.module",         # value frigate
    "_raw": "event.original",
}
# Fields taken from the SIEM row around the line (base.ROW_FIELDS).
ROW_ECS: dict[str, str] = {
    "pod_name": "orchestrator.resource.name",   # with orchestrator.resource.type "pod"
}

FIELD_MAP_ECS: dict[str, dict[str, str]] = {
    "nginx_access": {
        "c-ip": "source.ip",
        "remote-addr": "frigate.nginx.remote_addr",
        "cs-method": "http.request.method",
        "c-uri": "url.original",
        "cs-uri-stem": "url.path",
        "cs-uri-query": "url.query",
        "cs-version": "http.version",
        "sc-status": "http.response.status_code",
        "sc-bytes": "http.response.body.bytes",
        "cs-referer": "http.request.referrer",
        "cs-user-agent": "user_agent.original",
        "cs-x-forwarded-for": "frigate.nginx.x_forwarded_for",
        "request-time": "frigate.nginx.request_time",
        "upstream-time": "frigate.nginx.upstream_response_time",
    },
    "nginx_error": {
        "log_level": "log.level",
        "message": "message",
        "c-ip": "source.ip",
        "cs-method": "http.request.method",
        "c-uri": "url.original",
        "cs-version": "http.version",
        "cs-host": "frigate.nginx.host",
        "upstream": "frigate.nginx.upstream",
    },
    "frigate_app": {
        "logger": "log.logger",
        "log_level": "log.level",
        "message": "message",
        "db_username": "user.name",
        "app_version": "service.version",
    },
    "go2rtc": {
        "log_level": "log.level",
        "module": "log.logger",
        "message": "message",
    },
    "s6": {
        "program": "process.name",
        "service": "service.name",
        "action": "event.action",
        "log_level": "log.level",
        "message": "message",
    },
}
# Fields a parser adds per line: <prefix><key> -> <ECS namespace>.<key>.
DYNAMIC_ECS: dict[str, tuple[str, str]] = {
    "go2rtc": ("kv_", "frigate.go2rtc."),
}

# Where our value differs from what ECS (or Elastic's own nginx parsing) holds.
VALUE_NOTES: dict[str, str] = {
    "cs-uri-query": "decoded (%20 -> space); ECS url.query keeps it as sent",
    "cs-version": "'HTTP/1.1'; ECS http.version is '1.1'",
    "log_level": "lower case full name (info, warning, error, ...); ECS keeps the source's text",
    "request-time": "seconds; ECS event.duration would be nanoseconds",
    "upstream-time": "seconds",
    "db_username": "the username a login looked up, as sent (can hold an injection payload)",
    "cs-x-forwarded-for": "the X-Forwarded-For header as sent (a comma-separated address list)",
}


def ecs_field(log_type: str, field: str) -> str:
    """The ECS field of one of our fields (KeyError when it is not mapped)."""
    if field in COMMON_ECS:
        return COMMON_ECS[field]
    if field in ROW_ECS:
        return ROW_ECS[field]
    if field in FIELD_MAP_ECS[log_type]:
        return FIELD_MAP_ECS[log_type][field]
    prefix, namespace = DYNAMIC_ECS.get(log_type, (None, None))
    if prefix and field.startswith(prefix):
        return namespace + field[len(prefix):]
    raise KeyError(f"{log_type}: {field} has no ECS field")


assert set(COMMON_ECS) == set(COMMON_FIELDS)
assert set(ROW_ECS) == set(ROW_FIELDS)

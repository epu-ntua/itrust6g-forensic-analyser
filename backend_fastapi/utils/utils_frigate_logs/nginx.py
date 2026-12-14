"""nginx in the Frigate container: access lines and error lines.

access  10.244.52.64 - - [25/Sep/2026:11:10:51 +0000] "POST /api/login HTTP/1.1" 401 26
        "<referer>" "<user agent>" "<x-forwarded-for>" [request_time="0.176" upstream_response_time="0.170"]
        (the request is "" when a client connects and sends nothing, e.g. a port scan)
error   2026/10/21 11:06:20 [error] 242#242: *2 connect() failed (111: Connection refused)
        while connecting to upstream, client: 127.0.0.1, server: , request: "GET /api/version HTTP/1.1",
        upstream: "http://127.0.0.1:5001/auth", host: "127.0.0.1:5000"

Access field names are Sigma's webserver taxonomy. c-ip is the client: the first IP
address (IPv4 or IPv6) of X-Forwarded-For, else nginx's remote address (inside the
cluster that is the ingress, kept as remote-addr); the header itself is kept as
cs-x-forwarded-for. c-uri is the URI as sent; cs-uri-query is decoded.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Optional
from urllib.parse import unquote_plus

from utils.utils_frigate_logs.base import Parser, level

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"

ACCESS_FIELDS: tuple[str, ...] = (
    "c-ip", "remote-addr", "cs-method", "c-uri", "cs-uri-stem", "cs-uri-query", "cs-version",
    "sc-status", "sc-bytes", "cs-referer", "cs-user-agent", "cs-x-forwarded-for", "request-time",
    "upstream-time",
)
ERROR_FIELDS: tuple[str, ...] = (
    "log_level", "message", "c-ip", "cs-method", "c-uri", "cs-version", "cs-host", "upstream",
)

_ACCESS_RE = re.compile(
    rf'^(?P<remote>{_IP}|[0-9a-fA-F:]{{2,}}) - (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?(?: "(?P<xff>[^"]*)")?'
    r'(?: request_time="(?P<rt>[\d.]+)")?(?: upstream_response_time="(?P<urt>[^"]*)")?'
)
_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>[a-z]+)\] \d+#\d+: "
    r"(?:\*\d+ )?(?P<rest>.*)$"
)
# The ", key: value" context nginx appends to an error message.
_ERROR_CONTEXT_RE = re.compile(r', (client|server|request|upstream|host|subrequest|referrer): ("[^"]*"|[^,]*)')


def _number(text: Optional[str], kind=int):
    try:
        return kind(text)
    except (TypeError, ValueError):
        return None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _request(request: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    parts = request.split(" ")
    if len(parts) not in (2, 3) or not parts[0]:
        return None, None, None
    return (parts + [None])[:3]


def _uri_fields(uri: Optional[str]) -> dict:
    if not uri:
        return {}
    stem, _, query = uri.partition("?")
    return {"cs-uri-stem": stem or None, "cs-uri-query": unquote_plus(query) if query else None}


def parse_access(content: str) -> Optional[dict]:
    m = _ACCESS_RE.match(content)
    if not m:
        return None
    method, uri, version = _request(m.group("request"))
    xff_header = m.group("xff") if m.group("xff") not in (None, "", "-") else None
    xff = [a.strip() for a in (xff_header or "").split(",")]
    try:
        timestamp = datetime.strptime(m.group("time"), "%d/%b/%Y:%H:%M:%S %z").isoformat()
    except ValueError:
        timestamp = None
    return {
        "timestamp": timestamp,
        "c-ip": next((a for a in xff if _is_ip(a)), None) or m.group("remote"),
        "remote-addr": m.group("remote"),
        "cs-method": method,
        "c-uri": uri,
        **_uri_fields(uri),
        "cs-version": version,
        "sc-status": _number(m.group("status")),
        "sc-bytes": _number(m.group("bytes")),
        "cs-referer": m.group("referer"),
        "cs-user-agent": m.group("agent"),
        "cs-x-forwarded-for": xff_header,
        "request-time": _number(m.group("rt"), float),
        "upstream-time": _number(m.group("urt"), float),
    }


def parse_error(content: str) -> Optional[dict]:
    m = _ERROR_RE.match(content)
    if not m:
        return None
    rest = m.group("rest")
    context = {k: v.strip('"') for k, v in _ERROR_CONTEXT_RE.findall(rest)}
    first = _ERROR_CONTEXT_RE.search(rest)
    method, uri, version = _request(context.get("request", ""))
    try:
        timestamp = datetime.strptime(m.group("time"), "%Y/%m/%d %H:%M:%S").isoformat()
    except ValueError:
        timestamp = None
    return {
        "timestamp": timestamp,
        "log_level": level(m.group("level")),
        "message": rest[:first.start()] if first else rest,
        "c-ip": context.get("client") or None,
        "cs-method": method,
        "c-uri": uri,
        "cs-version": version,
        "cs-host": context.get("host") or None,
        "upstream": context.get("upstream") or None,
    }


PARSERS = (
    Parser("nginx_access", {"category": "webserver", "product": "frigate"}, ACCESS_FIELDS, parse_access),
    Parser("nginx_error", {"product": "frigate", "service": "nginx_error"}, ERROR_FIELDS, parse_error),
)

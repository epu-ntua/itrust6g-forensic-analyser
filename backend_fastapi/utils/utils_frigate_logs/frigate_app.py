"""Frigate's own (Python) log.

    [2026-10-21 12:06:00] frigate.api.auth               ERROR   : Error parsing jwt: Invalid JSON Web Signature
    [2026-09-25 13:11:00] peewee                         DEBUG   : ('SELECT ... WHERE ("t1"."username" = ?) ...', ['admin', 1, 0])

db_username: the username bound to Frigate's user lookup at login (peewee SQL debug
line, only logged at DEBUG level), the only place a login's username shows up.
app_version: Frigate's version, from its start line ("Starting Frigate (0.16.1-e664cb2)").
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from utils.utils_frigate_logs.base import Parser, level

FIELDS: tuple[str, ...] = ("logger", "log_level", "message", "db_username", "app_version")

_APP_RE = re.compile(
    r"^\[(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\] (?P<logger>\S+)\s+"
    r"(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s*: (?P<message>.*)$"
)
_VERSION_RE = re.compile(r"^Starting Frigate \((?P<version>[^)\s]+)\)$")
# Frigate's user lookup at login, with its bound parameters: [username, limit, offset].
_USER_LOOKUP_RE = re.compile(r'"username" = \?\).*?, (?P<params>\[.*\])\)\s*$')


def _db_username(message: str) -> Optional[str]:
    lookup = _USER_LOOKUP_RE.search(message)
    if not lookup:
        return None
    try:
        params = ast.literal_eval(lookup.group("params"))
    except (ValueError, SyntaxError):
        return None
    return params[0] if isinstance(params, list) and params and isinstance(params[0], str) else None


def parse(content: str) -> Optional[dict]:
    m = _APP_RE.match(content)
    if not m:
        return None
    return {
        "timestamp": m.group("time").replace(" ", "T"),
        "logger": m.group("logger"),
        "log_level": level(m.group("level")),
        "message": m.group("message"),
        "db_username": _db_username(m.group("message")),
        "app_version": (v.group("version") if (v := _VERSION_RE.match(m.group("message"))) else None),
    }


PARSERS = (Parser("frigate_app", {"product": "frigate", "service": "app"}, FIELDS, parse),)

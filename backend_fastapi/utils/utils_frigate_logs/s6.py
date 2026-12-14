"""s6-overlay, the Frigate container's process supervisor, and its service scripts.

    s6-rc: info: service nginx-log: starting
    s6-rc: info: service nginx successfully started
    [INFO] Starting NGINX...                  (echoed by a service's run script)

program is the s6 program (s6-rc, ...), absent on the run scripts' lines; service and
action come from "service <name>[:] <action>", with "successfully " left out of action.
"""
from __future__ import annotations

import re
from typing import Optional

from utils.utils_frigate_logs.base import Parser, level

FIELDS: tuple[str, ...] = ("program", "service", "action", "log_level", "message")

_S6_RE = re.compile(r"^(?P<program>s6-[\w-]+): (?:(?P<level>info|warning|warn|error|fatal): )?(?P<message>.*)$")
_SERVICE_RE = re.compile(r"^service (?P<service>[^\s:]+):? (?:successfully )?(?P<action>.+)$")
_SCRIPT_RE = re.compile(r"^\[(?P<level>INFO|WARNING|WARN|ERROR|DEBUG)\] (?P<message>.*)$")


def parse(content: str) -> Optional[dict]:
    m = _S6_RE.match(content)
    if m:
        service = _SERVICE_RE.match(m.group("message"))
        return {
            "program": m.group("program"),
            "service": service.group("service") if service else None,
            "action": service.group("action") if service else None,
            "log_level": level(m.group("level")),
            "message": m.group("message"),
        }
    m = _SCRIPT_RE.match(content)
    if m:
        return {"log_level": level(m.group("level")), "message": m.group("message")}
    return None


PARSERS = (Parser("s6", {"product": "frigate", "service": "s6"}, FIELDS, parse),)

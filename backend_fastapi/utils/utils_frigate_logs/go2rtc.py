"""go2rtc (Frigate's streaming server), zerolog console format.

    11:06:20.123 INF [rtsp] listen addr=:8554
    11:06:20.120 INF go2rtc platform=linux/amd64 revision=fa9c5b5 version=1.9.9

The line has the time of day only, so the event keeps the timestamp of the log
prefix. Each key=value becomes a field kv_<key>; message is the text before them.
"""
from __future__ import annotations

import re
from typing import Optional

from utils.utils_frigate_logs.base import Parser, level

FIELDS: tuple[str, ...] = ("log_level", "module", "message")
KV_PREFIX = "kv_"

_GO2RTC_RE = re.compile(
    r"^\d\d:\d\d:\d\d(?:\.\d+)? (?P<level>TRC|DBG|INF|WRN|ERR|FTL|PNC) "
    r"(?:\[(?P<module>[^\]]+)\] )?(?P<rest>.*)$"
)
_KV_RE = re.compile(r'(?:^|\s)(?P<key>[A-Za-z_][\w.-]*)=(?P<value>"(?:[^"\\]|\\.)*"|\S*)')


def parse(content: str) -> Optional[dict]:
    m = _GO2RTC_RE.match(content)
    if not m:
        return None
    rest = m.group("rest")
    pairs = list(_KV_RE.finditer(rest))
    event = {
        "log_level": level(m.group("level")),
        "module": m.group("module"),
        "message": (rest[:pairs[0].start()] if pairs else rest).strip() or None,
    }
    for pair in pairs:
        event[KV_PREFIX + pair.group("key")] = pair.group("value").strip('"')
    return event


PARSERS = (Parser("go2rtc", {"product": "frigate", "service": "go2rtc"}, FIELDS, parse,
                  dynamic_prefix=KV_PREFIX),)

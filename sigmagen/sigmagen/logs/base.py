"""What every Frigate log parser declares: its log type, logsource, fields and parse function."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

# Fields every event has, whatever its parser.
COMMON_FIELDS: tuple[str, ...] = ("timestamp", "log_type", "source", "_raw")
# Fields taken from a SIEM row around the line (not from the line), when the row has them.
ROW_FIELDS: tuple[str, ...] = ("pod_name",)
SOURCE = "frigate"

# Log levels as written by each source -> one lower case name.
_LEVELS = {
    "trc": "trace", "trace": "trace",
    "dbg": "debug", "debug": "debug",
    "inf": "info", "info": "info", "notice": "notice",
    "wrn": "warning", "warn": "warning", "warning": "warning",
    "err": "error", "error": "error",
    "crit": "critical", "critical": "critical", "ftl": "critical", "fatal": "critical",
    "alert": "alert", "emerg": "emergency", "pnc": "panic", "panic": "panic",
}


def level(text: Optional[str]) -> Optional[str]:
    """A log level in its lower case full name (``INF`` -> ``info``, ``warn`` -> ``warning``)."""
    if not text:
        return None
    return _LEVELS.get(text.strip().lower(), text.strip().lower())


@dataclass(frozen=True)
class Parser:
    """One line format. ``parse`` gets the line content (timestamp prefixes removed)
    and returns its fields, or None when the content is not this format; it may set
    ``timestamp`` from the line's own time. ``fields`` lists the fields it can set
    (besides COMMON_FIELDS); ``dynamic_prefix`` names fields it adds per line."""
    log_type: str
    logsource: dict
    fields: tuple[str, ...]
    parse: Callable[[str], Optional[dict]]
    dynamic_prefix: Optional[str] = None

"""Read a Frigate container log and parse every line with the parser of its source.

A line as the cluster logs it (and acquisition saves it):

    <k8s ts>Z [<docker ts>  ]<content>
    2026-10-21T11:06:21.783757484Z 2026-10-21 11:06:21.783555919  [2026-10-21 11:06:21] frigate.util.config  INFO : ...
    2026-10-21T11:06:15.936495583Z s6-rc: info: service s6rc-fdholder: starting

The prefixes are removed and the content goes to the first parser (PARSERS) that
recognises it; a line none recognises is kept as unparsed. Each event has the
parser's fields (those without a value left out) plus COMMON_FIELDS:

    timestamp  the k8s timestamp (UTC, as a k8s log collector sets it), else the
               SIEM row's _time, else the line's own time (the app and nginx error
               lines' own times have no zone: container local time)
    log_type   the parser's log type (nginx_access, nginx_error, frigate_app, go2rtc, s6)
    source     "frigate"
    _raw       the line as read

Events read from SIEM rows also carry the row's ROW_FIELDS (pod_name) when set.

Parsing never raises because of a line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from utils.utils_frigate_logs import frigate_app, go2rtc, nginx, s6
from utils.utils_frigate_logs.base import COMMON_FIELDS, ROW_FIELDS, SOURCE, Parser

# In matching order: the most specific formats first.
PARSERS: tuple[Parser, ...] = (*nginx.PARSERS, *frigate_app.PARSERS, *go2rtc.PARSERS, *s6.PARSERS)
PARSER_BY_TYPE: dict[str, Parser] = {p.log_type: p for p in PARSERS}
LOG_TYPES: tuple[str, ...] = tuple(PARSER_BY_TYPE)

_K8S_RE = re.compile(r"^(?P<date>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?P<frac>\.\d+)?Z ")
_DOCKER_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?  ")


def fields_of(log_type: str) -> tuple[str, ...]:
    """Every field an event of this log type can have (the parser's and COMMON_FIELDS)."""
    return COMMON_FIELDS + PARSER_BY_TYPE[log_type].fields


def split_prefix(line: str) -> tuple[Optional[str], str]:
    """(k8s timestamp as ISO 8601 UTC, or None; the line's content)."""
    timestamp = None
    m = _K8S_RE.match(line)
    if m:
        frac = (m.group("frac") or "")[:7]          # nanoseconds -> microseconds
        timestamp = f"{m.group('date')}{frac}+00:00"
        line = line[m.end():]
    m = _DOCKER_RE.match(line)
    if m:
        line = line[m.end():]
    return timestamp, line


def parse_line(line: str, fallback_time: Optional[str] = None) -> Optional[dict]:
    """One log line as an event, or None when no parser recognises it."""
    raw = line.rstrip("\r\n")
    prefix_time, content = split_prefix(raw)
    for parser in PARSERS:
        fields = parser.parse(content)
        if fields is None:
            continue
        own_time = fields.pop("timestamp", None)
        event = {
            "timestamp": prefix_time or fallback_time or own_time,
            "log_type": parser.log_type,
            "source": SOURCE,
            **fields,
            "_raw": raw,
        }
        return {k: v for k, v in event.items() if v is not None}
    return None


def read_lines(path: Path) -> list[tuple[str, Optional[str], dict]]:
    """(line, time, row fields) of a log file: the container log as text, or SIEM rows
    (a JSON array of {"_time", "_raw", "pod_name", ...}, as acquisition saves them).
    Row fields are the row's ROW_FIELDS that have a value ({} for text logs)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        try:
            rows = json.loads(text)
        except json.JSONDecodeError:
            rows = None
        if isinstance(rows, dict):
            rows = rows.get("rows") or rows.get("results") or []
        if isinstance(rows, list):
            out = []
            for row in rows:
                if isinstance(row, dict):
                    raw = row.get("_raw") or row.get("raw") or row.get("message")
                    if isinstance(raw, str):
                        extra = {k: row[k] for k in ROW_FIELDS if isinstance(row.get(k), str) and row[k]}
                        time = row.get("_time") if isinstance(row.get("_time"), str) else None
                        out.append((raw, time, extra))
                elif isinstance(row, str):
                    out.append((row, None, {}))
            return out
    return [(line, None, {}) for line in text.splitlines()]


def parse_frigate_log(path: Path) -> dict:
    """Every event of a Frigate log file in file order, and the lines no parser
    recognised (blank lines are left out of both):

        {"events": [...], "unparsed": ["<line>", ...]}
    """
    events, unparsed = [], []
    for line, time, extra in read_lines(Path(path)):
        if not line.strip():
            continue
        event = parse_line(line, time)
        if event is None:
            unparsed.append(line.rstrip("\r\n"))
        else:
            if extra:
                event = {**{k: v for k, v in event.items() if k != "_raw"}, **extra, "_raw": event["_raw"]}
            events.append(event)
    return {"events": events, "unparsed": unparsed}


def write_events(events: list[dict], out_dir: Path, stem: str) -> dict[str, Path]:
    """The events as one JSONL per log type, ``{out_dir}/{stem}_{log_type}_events.jsonl``;
    returns the files written by log type."""
    by_type: dict[str, list[dict]] = {}
    for event in events:
        by_type.setdefault(event["log_type"], []).append(event)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for log_type, items in by_type.items():
        path = out_dir / f"{stem}_{log_type}_events.jsonl"
        with path.open("w", encoding="utf-8") as f:
            for event in items:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        written[log_type] = path
    return written

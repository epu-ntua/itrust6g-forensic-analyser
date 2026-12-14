"""Frigate container log parsers: a copy of sigmagen/sigmagen/logs/ (without targets.py).

Do not edit the modules here: change them in SigmaGen and run
``python scripts/sync_frigate_logs.py`` (tests/test_frigate_logs_copy.py checks the copy).
"""
from utils.utils_frigate_logs.common import (
    LOG_TYPES,
    PARSER_BY_TYPE,
    PARSERS,
    fields_of,
    parse_frigate_log,
    parse_line,
    write_events,
)

__all__ = ["LOG_TYPES", "PARSER_BY_TYPE", "PARSERS", "fields_of", "parse_frigate_log",
           "parse_line", "write_events"]

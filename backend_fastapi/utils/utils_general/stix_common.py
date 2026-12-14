"""
STIX 2.1 building blocks shared by every component that writes STIX for a case
(correlator, STIX Builder, OpenCTI publisher), so their objects agree:

    ID_NAMESPACE        UUIDv5 namespace of the ids the Forensic Analyser derives
    sdo_id(type, ...)   deterministic id of an SDO / SRO from its key parts
    sco_id(obj)         the standard STIX 2.1 id of a Cyber Observable (UUIDv5 over
                        its id-contributing properties, via the stix2 library)
    stix_time(value)    a time in STIX format, "YYYY-MM-DDTHH:MM:SS.sssZ" (UTC)
    author(created)     the "Forensic Analyser" identity (one fixed id)
    TLP_MARKING         the standard TLP:AMBER marking-definition
    printable(text)     text with every character outside printable ASCII escaped

Deterministic ids: the same case and the same data always give the same ids, so a
rerun produces the same objects and OpenCTI updates them instead of adding copies.
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Optional, Union

import stix2

ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "forensic-analyser")
AUTHOR_NAME = "Forensic Analyser"
AUTHOR_ID = f"identity--{uuid.uuid5(ID_NAMESPACE, 'author')}"
TLP_MARKING = json.loads(stix2.TLP_AMBER.serialize())

# STIX 2.1 Cyber Observable classes the FA creates, by type (sco_id).
_SCO_CLASSES = {
    "ipv4-addr": stix2.IPv4Address,
    "ipv6-addr": stix2.IPv6Address,
    "network-traffic": stix2.NetworkTraffic,
    "software": stix2.Software,
    "artifact": stix2.Artifact,
    "user-account": stix2.UserAccount,
}


def sdo_id(object_type: str, *parts: str) -> str:
    """``<type>--uuid5(ID_NAMESPACE, "<part>|<part>|...")``."""
    return f"{object_type}--{uuid.uuid5(ID_NAMESPACE, '|'.join(str(p) for p in parts))}"


def sco_id(obj: dict) -> str:
    """The standard STIX 2.1 id of an SCO dict (without "id"): the stix2 library
    derives it from the type's id-contributing properties. References inside the
    dict (e.g. network-traffic src_ref) must already be ids."""
    cls = _SCO_CLASSES[obj["type"]]
    fields = {k: v for k, v in obj.items() if k not in ("type", "id", "spec_version")}
    return cls(allow_custom=True, **fields).id


def stix_time(value: Union[datetime, str, None]) -> Optional[str]:
    """A datetime (naive = UTC) or an ISO 8601 string as a STIX timestamp, millisecond
    precision, e.g. "2026-09-25T13:43:04.468Z". None (or an unreadable string) gives None."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        if "." in text:  # nanoseconds (k8s) -> microseconds, which fromisoformat reads
            head, _, rest = text.partition(".")
            digits = "".join(c for c in rest if c.isdigit())
            zone = rest[len(digits):]
            text = f"{head}.{digits[:6].ljust(6, '0')}{zone}"
        try:
            value = datetime.fromisoformat(text)
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def author(created: str) -> dict:
    """The Forensic Analyser identity, the author of everything the FA sends."""
    return {
        "type": "identity", "spec_version": "2.1", "id": AUTHOR_ID,
        "created": created, "modified": created,
        "name": AUTHOR_NAME, "identity_class": "system",
    }


def printable(text, limit: Optional[int] = None) -> str:
    """``text`` (first ``limit`` characters) with every character outside printable
    ASCII written as an escape (\\xNN, \\uNNNN), so binary payload bytes stay readable
    and never break JSON / YAML consumers."""
    text = str(text)
    if limit is not None:
        text = text[:limit]
    out = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)

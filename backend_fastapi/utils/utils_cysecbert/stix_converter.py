"""
Converts SCOIndicatorClassifier output → STIX 2.1 Indicator SDOs + based-on Relationships.

For each SCO whose indicator_type is non-None:
  - An Indicator SDO is created with indicator_types and a pattern derived from the SCO.
  - A Relationship SRO (based-on) links the Indicator back to its source SCO.

All original SCOs plus the new Indicators and Relationships are packed into a Bundle.
Ids are deterministic (stix_common.sdo_id from ``id_seed``, the SCO id and the label),
so classifying the same SCOs again gives the same objects (and OpenCTI updates them
instead of adding duplicates).
"""

# from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from utils.utils_general.stix_common import sdo_id, stix_time


def sco_to_indicator_pattern(sco: Dict[str, Any]) -> Optional[str]:
    """Derive a STIX 2.1 pattern string from a plain SCO dict. Returns None if unsupported."""
    sco_type = sco.get("type", "")

    if sco_type in ("ipv4-addr", "ipv6-addr"):
        val = sco.get("value")
        return f"[{sco_type}:value = '{val}']" if val else None

    if sco_type == "mac-addr":
        val = sco.get("value")
        return f"[mac-addr:value = '{val}']" if val else None

    if sco_type == "domain-name":
        val = sco.get("value")
        return f"[domain-name:value = '{val}']" if val else None

    if sco_type == "url":
        val = sco.get("value")
        return f"[url:value = '{val}']" if val else None

    if sco_type == "email-addr":
        val = sco.get("value")
        return f"[email-addr:value = '{val}']" if val else None

    if sco_type == "file":
        hashes: Dict[str, str] = sco.get("hashes") or {}
        for algo in ("SHA-256", "MD5", "SHA-1"):
            if algo in hashes:
                return f"[file:hashes.'{algo}' = '{hashes[algo]}']"
        name = sco.get("name")
        return f"[file:name = '{name}']" if name else None

    if sco_type == "network-traffic":
        dst_port = sco.get("dst_port")
        protocols: List[str] = sco.get("protocols") or []
        proto = protocols[0] if protocols else None
        if dst_port is not None and proto:
            return f"[network-traffic:dst_port = {dst_port} AND network-traffic:protocols[*] = '{proto}']"
        if dst_port is not None:
            return f"[network-traffic:dst_port = {dst_port}]"
        return None

    if sco_type == "user-account":
        uid = sco.get("user_id")
        return f"[user-account:user_id = '{uid}']" if uid else None

    if sco_type == "windows-registry-key":
        key = sco.get("key")
        return f"[windows-registry-key:key = '{key}']" if key else None

    if sco_type == "mutex":
        name = sco.get("name")
        return f"[mutex:name = '{name}']" if name else None

    if sco_type == "process":
        name = sco.get("name")
        return f"[process:name = '{name}']" if name else None

    return None


def classifications_to_stix_bundle(
    scos: List[Dict[str, Any]],
    classifications: Dict[str, Optional[str]],
    valid_from: Optional[str] = None,
    id_seed: str = "",
) -> Dict[str, Any]:
    """
    Build a STIX 2.1 bundle from SCOIndicatorClassifier output.

    For each SCO whose indicator_type is non-None and whose type supports
    pattern derivation, creates:
      - An Indicator SDO (indicator_types set to the classified label, pattern derived
        from the SCO value, valid_from set to *valid_from*).
      - A Relationship SRO with relationship_type "based-on" from the Indicator to the SCO.

    SCOs that classify as None or have no derivable pattern are included in the bundle
    as plain observables but produce no Indicator.

    Parameters
    ----------
    scos            List of SCO dicts; each must carry "id" and "type".
    classifications Mapping returned by classify_scos_batch() — sco_id → str | None.
    valid_from      ISO 8601 timestamp for Indicator valid_from / created / modified.
                    Defaults to the current UTC time.
    id_seed         Part of every id (e.g. the case name and input file), so two
                    inputs never share an indicator id.

    Returns
    -------
    dict  STIX 2.1 bundle with spec_version "2.1".
    """
    ts = stix_time(valid_from) or stix_time(datetime.now(timezone.utc))
    sco_by_id: Dict[str, Dict[str, Any]] = {
        sco["id"]: sco for sco in scos if "id" in sco
    }

    stix_objects: List[Dict[str, Any]] = list(scos)

    for sco_id, indicator_type in classifications.items():
        if indicator_type is None:
            continue

        sco = sco_by_id.get(sco_id)
        if sco is None:
            continue

        pattern = sco_to_indicator_pattern(sco)
        if pattern is None:
            continue

        indicator_id = sdo_id("indicator", id_seed, sco_id, indicator_type)

        stix_objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": ts,
            "modified": ts,
            "name": f"CySecBERT: {sco.get('type', 'observable')} → {indicator_type}",
            "description": (
                f"Auto-classified by CySecBERT SCO Indicator Classifier. "
                f"SCO type: {sco.get('type')} | "
                f"Assigned indicator type: {indicator_type} | "
                f"Source SCO id: {sco_id}"
            ),
            "indicator_types": [indicator_type],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": ts,
        })

        stix_objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": sdo_id("relationship", id_seed, indicator_id, "based-on", sco_id),
            "created": ts,
            "modified": ts,
            "relationship_type": "based-on",
            "source_ref": indicator_id,
            "target_ref": sco_id,
        })

    return {
        "type": "bundle",
        "spec_version": "2.1",
        "id": sdo_id("bundle", id_seed, "sco"),
        "objects": stix_objects,
    }

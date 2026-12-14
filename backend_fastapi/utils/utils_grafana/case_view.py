"""
Read-only views of a case's files, served to Grafana by the /grafana/view endpoints.

Nothing here writes anything, and nothing here is called by the pipeline: the
functions only read case_info.json and the files it lists. A case, section or file
that does not exist (yet) gives an empty list, so a panel stays empty until the
stage that produces its data has run.

Large files (raw and benign-filtered Suricata logs, web log events) are read line by
line and reading stops after ``limit`` matching rows.
"""

import csv
import glob
import json
import os
import re
from collections import Counter
from typing import Callable, Dict, Iterable, Iterator, List, Optional

from utils.utils_general import case_management as cm

MAX_ROWS = 1000          # default row cap for large files
MAX_ROWS_LIMIT = 5000    # highest cap a request may ask for
MAX_TEXT = 300           # long strings (payload samples, descriptions) are cut to this

_CASE_NAME = re.compile(r"^Case_[A-Za-z0-9]+_[A-Za-z0-9_]+$")

# Header of Argus CSV exports; the benign filter writes its argus output without it.
ARGUS_COLUMNS = (
    "StartTime,Flgs,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,TotPkts,TotBytes,State,Seq,Dur,"
    "RunTime,Mean,Sum,Min,Max,sTos,dTos,sDSb,dDSb,sTtl,dTtl,sHops,dHops,Cause,SrcPkts,"
    "DstPkts,SrcBytes,DstBytes,Offset,Load,SrcLoad,DstLoad,Loss,SrcLoss,DstLoss,pLoss,"
    "SrcGap,DstGap,Rate,SrcRate,DstRate,SrcWin,DstWin,sVid,dVid,TcpRtt,SynAck,AckDat"
).split(",")

# Columns of the Suricata Eve table (eve lines have dozens of event-specific fields).
EVE_COLUMNS = ("timestamp", "event_type", "src_ip", "src_port", "dest_ip", "dest_port",
               "proto", "app_proto", "alert.signature", "alert.category", "alert.severity",
               "flow_id")

_FAST_LINE = re.compile(
    r"^(?P<timestamp>\S+)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r"(?P<signature>.*?)\s+\[\*\*\]\s*"
    r"(?:\[Classification:\s*(?P<classification>[^\]]*)\]\s*)?"
    r"(?:\[Priority:\s*(?P<priority>\d+)\]\s*)?"
    r"(?:\{(?P<proto>[^}]*)\}\s*(?P<src>\S+)\s*->\s*(?P<dest>\S+))?")
_FAST_LEVEL = {"1": "high", "2": "medium", "3": "low"}


# --------------------------------------------------------------------------- helpers

def case_dir(case_name: str) -> Optional[str]:
    """The case folder, or None if the name is not a case name or the case does not exist."""
    if not _CASE_NAME.match(case_name or ""):
        return None
    path = os.path.join(cm.DATA_PROCESSING, case_name)
    return path if os.path.isfile(os.path.join(path, cm.CASE_INFO_FILE)) else None


def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def case_info(case_name: str) -> dict:
    """case_info.json of the case, or {} (writes are atomic, so no lock is needed)."""
    folder = case_dir(case_name)
    data = _read_json(os.path.join(folder, cm.CASE_INFO_FILE)) if folder else None
    return data if isinstance(data, dict) else {}


def _file(folder: str, rel: str) -> Optional[str]:
    """Absolute path of a case-relative file, if it exists inside the case folder."""
    path = os.path.realpath(os.path.join(folder, rel))
    if not path.startswith(os.path.realpath(folder) + os.sep) or not os.path.isfile(path):
        return None
    return path


def _outputs(info: dict, section: str) -> Dict[str, dict]:
    value = info.get(section)
    return value if isinstance(value, dict) else {}


def _short(value):
    if isinstance(value, str) and len(value) > MAX_TEXT:
        return value[:MAX_TEXT] + "…"
    return value


def flatten(obj: dict, prefix: str = "") -> dict:
    """Nested dicts become dotted keys; lists become a "; "-joined string."""
    row = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            row.update(flatten(value, f"{name}."))
        elif isinstance(value, list):
            row[name] = _short("; ".join(
                v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in value))
        else:
            row[name] = _short(value)
    return row


def uniform(rows: List[dict]) -> List[dict]:
    """
    Give every row the same keys, and every column one value type: a column with
    mixed types (Argus Dport is 80 in one row and "https" in the next) becomes text,
    and ints become floats in a column that also has floats. Grafana's Infinity
    backend parser crashes on mixed-type columns.
    """
    columns: Dict[str, set] = {}
    for row in rows:
        for key, value in row.items():
            kinds = columns.setdefault(key, set())
            if value is not None:
                kinds.add("bool" if isinstance(value, bool) else
                          "int" if isinstance(value, int) else
                          "float" if isinstance(value, float) else "str")
    as_text = {k for k, kinds in columns.items() if len(kinds - {"int", "float"}) > 0 and len(kinds) > 1}
    as_float = {k for k, kinds in columns.items() if kinds == {"int", "float"}}
    out = []
    for row in rows:
        fixed = {}
        for key in columns:
            value = row.get(key)
            if value is not None and key in as_text:
                value = str(value)
            elif value is not None and key in as_float:
                value = float(value)
            fixed[key] = value
        out.append(fixed)
    return out


def _number(value):
    """CSV text as int/float when it is one, so Grafana sorts it as a number."""
    if not isinstance(value, str):
        return value
    try:
        return int(value)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


def _regex(pattern: Optional[str]) -> Optional[re.Pattern]:
    """A filter value from a dashboard variable; empty or match-all means no filter."""
    if pattern is None or pattern.strip() in ("", ".*", "*", "$__all", "All"):
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return re.compile(re.escape(pattern), re.IGNORECASE)


def _matches(row: dict, filters: Dict[str, Optional[str]]) -> bool:
    for field, pattern in filters.items():
        rx = _regex(pattern)
        if rx and not rx.search(str(row.get(field, "") or "")):
            return False
    return True


def _cap(limit: Optional[int]) -> int:
    return max(1, min(int(limit or MAX_ROWS), MAX_ROWS_LIMIT))


def _take(rows: Iterable[dict], filters: Dict[str, Optional[str]], limit: int) -> List[dict]:
    out = []
    for row in rows:
        if _matches(row, filters):
            out.append(row)
            if len(out) >= limit:
                break
    return out


def _bundle_objects(path: str) -> List[dict]:
    data = _read_json(path)
    if isinstance(data, dict):
        objects = data.get("objects", [data] if data.get("type") else [])
    elif isinstance(data, list):
        objects = data
    else:
        objects = []
    return [o for o in objects if isinstance(o, dict)]


def _json_rows(path: str) -> Iterator[dict]:
    """Rows of a JSON array file or of a JSON-lines file, read lazily for JSON lines."""
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.read(1)
        while first and first.isspace():
            first = f.read(1)
        f.seek(0)
        if first == "[":
            data = _read_json(path) or []
            for item in data:
                if isinstance(item, dict):
                    yield item
            return
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                yield item


# --------------------------------------------------------------------------- cases

def _overall(status: dict) -> str:
    overall = (status.get("overall") or {}).get("state")
    if overall and overall != "pending":
        return overall
    states = [v.get("state") for k, v in status.items() if k != "overall" and isinstance(v, dict)]
    # No overall result yet: pending until a stage has started, then running.
    return "pending" if all(s == "pending" for s in states) else "running"


def list_cases() -> List[dict]:
    """One row per case folder, newest first."""
    rows = []
    for path in glob.glob(os.path.join(cm.DATA_PROCESSING, "Case_*", cm.CASE_INFO_FILE)):
        info = _read_json(path)
        if not isinstance(info, dict):
            continue
        status = info.get("pipeline_status") or {}
        grafana = info.get("grafana") or {}
        running = [k for k, v in status.items() if isinstance(v, dict) and v.get("state") == "running"]
        failed = [k for k, v in status.items()
                  if k != "overall" and isinstance(v, dict) and v.get("state") == "failed"]
        rows.append({
            "case_name": info.get("case_name") or os.path.basename(os.path.dirname(path)),
            "origin": info.get("origin"),
            "source": info.get("source"),
            "created_at": info.get("created_at"),
            "status": _overall(status),
            "current_stage": ", ".join(running),
            "failed_stages": ", ".join(failed),
            "dashboard_uid": grafana.get("dashboard_uid") or "",
            "dashboard_error": grafana.get("error") or "",
        })
    rows.sort(key=lambda r: r.get("created_at") or "", reverse=True)
    return rows


def overview(case_name: str) -> List[dict]:
    info = case_info(case_name)
    if not info:
        return []
    trigger = info.get("trigger") or {}
    return [{
        "case_name": info.get("case_name"),
        "origin": info.get("origin"),
        "source": info.get("source"),
        "created_at": info.get("created_at"),
        "status": _overall(info.get("pipeline_status") or {}),
        "trigger": trigger.get("type"),
        "queue": trigger.get("queue"),
        "fa_version": trigger.get("fa_version"),
    }]


def pipeline_status(case_name: str) -> List[dict]:
    status = case_info(case_name).get("pipeline_status") or {}
    return [{"stage": stage, "state": s.get("state"), "duration_seconds": s.get("duration_seconds"),
             "error": _short(s.get("error")), "finished_at": s.get("generated_at")}
            for stage, s in status.items() if isinstance(s, dict)]


def case_files(case_name: str) -> List[dict]:
    """Every file case_info.json lists (downloaded data and stage outputs), with its size."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    listed = []
    for group, paths in (info.get("downloaded_data") or {}).items():
        listed += [(f"input: {group}", p) for p in paths if isinstance(p, str)]
    for section, value in info.items():
        if section.endswith("_output") and isinstance(value, dict):
            listed += [(section[:-len("_output")], p) for p in value]
    rows = []
    for group, rel in listed:
        path = _file(folder, rel)
        rows.append({"group": group, "file": rel, "exists": bool(path),
                     "size_mb": round(os.path.getsize(path) / 1e6, 2) if path else None})
    return rows


def counts(case_name: str) -> List[dict]:
    """Totals per stage, from the summaries the stages record in case_info.json."""
    info = case_info(case_name)
    if not info:
        return []
    row = {}
    for entry in _outputs(info, "benign_filter_output").values():
        log = entry.get("log_type", "other")
        row[f"{log}_attacks_kept"] = row.get(f"{log}_attacks_kept", 0) + (entry.get("attacks_kept") or 0)
        row[f"{log}_benign_dropped"] = row.get(f"{log}_benign_dropped", 0) + (entry.get("benign_dropped") or 0)
    row["dpi_findings"] = sum(e.get("total_events") or 0 for e in _outputs(info, "dpi_output").values())
    row["correlated_traces"] = len(correlator(case_name))
    sco = _outputs(info, "sco_classifier_output").values()
    row["sco_classified"] = sum(e.get("scos_classified") or 0 for e in sco)
    row["sco_indicators"] = sum(e.get("indicators_created") or 0 for e in sco)
    row["frigate_stix_objects"] = sum(sum((e.get("objects") or {}).values())
                                      for e in _outputs(info, "frigate_stix_output").values())
    sigma = _outputs(info, "sigmagen_output").values()
    row["rules_valid"] = sum(e.get("valid_rules") or 0 for e in sigma)
    row["rules_invalid"] = sum(e.get("invalid_saved") or 0 for e in sigma)
    row["rules_sent"] = sum(1 for e in _outputs(info, "publish_rules_output").values() if e.get("sent"))
    return [row]


# --------------------------------------------------------------------------- stage data

def dpi(case_name: str, attack_type: Optional[str] = None) -> List[dict]:
    """DPI findings from the pipeline; the case's input dpi/ files if DPI has not produced any."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    rels = list(_outputs(info, "dpi_output")) or (info.get("downloaded_data") or {}).get("dpi", [])
    rows = []
    for rel in rels:
        path = _file(folder, rel)
        if not path:
            continue
        for item in _json_rows(path):
            row = flatten(item)
            row["file"] = rel
            rows.append(row)
    return [r for r in rows if _matches(r, {"attack_type": attack_type})]


def _suricata_files(info: dict, log: str, filtered: bool) -> List[str]:
    if filtered:
        return [rel for rel, e in _outputs(info, "benign_filter_output").items()
                if e.get("log_type") == log]
    raw = (info.get("downloaded_data") or {}).get("suricata", [])
    if log == "eve":
        return [p for p in raw if p.endswith(".json")]
    if log == "fast":
        return [p for p in raw if p.endswith(".log")]
    return [p for p in raw if "argus" in os.path.basename(p) and p.endswith(".csv")]


def _eve_rows(path: str) -> Iterator[dict]:
    for item in _json_rows(path):
        flat = flatten({k: v for k, v in item.items() if k in ("alert",) or not isinstance(v, (dict, list))})
        yield {col: flat.get(col) for col in EVE_COLUMNS}


def _fast_rows(path: str) -> Iterator[dict]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            m = _FAST_LINE.match(line)
            g = m.groupdict() if m else {}
            yield {
                "line_number": number,
                "timestamp": g.get("timestamp"),
                "log_level": _FAST_LEVEL.get(g.get("priority") or "", "info"),
                "priority": _number(g.get("priority")),
                "signature_id": _number(g.get("sid")),
                "signature": g.get("signature"),
                "classification": g.get("classification"),
                "proto": g.get("proto"),
                "src": g.get("src"),
                "dest": g.get("dest"),
                "message": _short(line),
            }


def _argus_rows(path: str) -> Iterator[dict]:
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        header = None
        for values in reader:
            if not values:
                continue
            if header is None:
                if values[0].strip() == "StartTime":
                    header = [v.strip() for v in values]
                    continue
                header = ARGUS_COLUMNS
            yield {col: _number(v.strip()) for col, v in zip(header, values)}


_SURICATA_READERS: Dict[str, Callable[[str], Iterator[dict]]] = {
    "eve": _eve_rows, "fast": _fast_rows, "argus": _argus_rows}


def suricata(case_name: str, log: str, filtered: bool, filters: Dict[str, Optional[str]],
             limit: Optional[int] = None) -> List[dict]:
    """First ``limit`` rows of the raw or benign-filtered Suricata log that match ``filters``."""
    info, folder = case_info(case_name), case_dir(case_name)
    reader = _SURICATA_READERS.get(log)
    if not folder or not reader:
        return []
    limit, rows = _cap(limit), []
    for rel in _suricata_files(info, log, filtered):
        path = _file(folder, rel)
        if path:
            rows += _take(reader(path), filters, limit - len(rows))
        if len(rows) >= limit:
            break
    return rows


def correlation_table(case_name: str, filters: Dict[str, Optional[str]]) -> List[dict]:
    """The correlator transition table (correlation/*.csv in the case's input data)."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    rows = []
    for rel in (info.get("downloaded_data") or {}).get("correlation", []):
        path = _file(folder, rel)
        if not path or not path.endswith(".csv"):
            continue
        with open(path, encoding="utf-8", errors="replace", newline="") as f:
            rows += [{k: _number(v) for k, v in r.items()} for r in csv.DictReader(f)]
    return [r for r in rows if _matches(r, filters)]


def correlation_summary(case_name: str) -> List[dict]:
    rows = correlation_table(case_name, {})
    if not rows:
        return []
    probs = [r["Probability"] for r in rows if isinstance(r.get("Probability"), (int, float))]
    attackers = Counter(a.strip() for r in rows
                        for a in str(r.get("Top_Attackers") or "").split(";") if a.strip())
    return [{
        "transitions": len(rows),
        "steps": len({r.get("Source_Step") for r in rows} | {r.get("Target_Step") for r in rows}),
        "total_transition_count": sum(r.get("Transition_Count") or 0 for r in rows
                                      if isinstance(r.get("Transition_Count"), (int, float))),
        "avg_probability": round(sum(probs) / len(probs), 3) if probs else None,
        "max_probability": max(probs) if probs else None,
        "total_est_raw_packets": sum(r.get("Est_Raw_Packets") or 0 for r in rows
                                     if isinstance(r.get("Est_Raw_Packets"), (int, float))),
        "top_attackers": ", ".join(a for a, _ in attackers.most_common(5)),
    }]


def _description_field(description: str, label: str) -> Optional[str]:
    m = re.search(rf"{re.escape(label)}:\s*(.+)", description or "")
    return m.group(1).strip() if m else None


def correlator(case_name: str) -> List[dict]:
    """Correlated attack traces: the indicators of the correlator's STIX bundles."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    rows = []
    for rel in _outputs(info, "correlator_output"):
        path = _file(folder, rel)
        if not path:
            continue
        objects = _bundle_objects(path)
        sightings = {o.get("sighting_of_ref"): o.get("count") for o in objects if o.get("type") == "sighting"}
        for o in objects:
            if o.get("type") != "indicator":
                continue
            desc = o.get("description") or ""
            events = _description_field(desc, "Total Trace Events")
            rows.append({
                "name": o.get("name"),
                "attacker_ip": _description_field(desc, "Attacker IP"),
                "process_graph": _short(_description_field(desc, "Process Graph (DFG Edges)")),
                "layers": _description_field(desc, "Telemetry Penetration"),
                "trace_events": _number(events) if events else None,
                "sightings": sightings.get(o.get("id")),
                "pattern": o.get("pattern"),
                "valid_from": o.get("valid_from"),
                "labels": "; ".join(o.get("labels") or []),
                "file": rel,
            })
    return rows


def _stix_rows(folder: str, rels: Iterable[str], kind: str) -> List[dict]:
    rows = []
    for rel in rels:
        path = _file(folder, rel)
        if not path:
            continue
        for o in _bundle_objects(path):
            hashes = o.get("hashes") or {}
            rows.append({
                "kind": kind,
                "type": o.get("type"),
                "name": _short(o.get("name") or o.get("value") or o.get("key") or o.get("pattern")),
                "hashes": "; ".join(f"{k}={v}" for k, v in hashes.items()) if isinstance(hashes, dict) else None,
                "created": o.get("created") or o.get("valid_from"),
                "id": o.get("id"),
                "file": rel,
            })
    return rows


def sco(case_name: str) -> List[dict]:
    """Objects of the SCO classifier's output bundles."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    return _stix_rows(folder, _outputs(info, "sco_classifier_output"), "sco")


def stix(case_name: str) -> List[dict]:
    """Objects of the case's input STIX bundles, of the STIX Builder's Frigate objects and
    of the CTI bundle sent to OpenCTI."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    return (_stix_rows(folder, (info.get("downloaded_data") or {}).get("stix", []), "input")
            + _stix_rows(folder, _outputs(info, "frigate_stix_output"), "frigate")
            + _stix_rows(folder, _outputs(info, "publish_cti_output"), "cti"))


def stix_bundle(case_name: str) -> dict:
    """One bundle for the STIX graph: the correlator's, else the first input bundle."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return {"type": "bundle", "objects": []}
    rels = list(_outputs(info, "correlator_output")) + (info.get("downloaded_data") or {}).get("stix", [])
    for rel in rels:
        path = _file(folder, rel)
        data = _read_json(path) if path else None
        if isinstance(data, dict) and data.get("objects"):
            return data
    return {"type": "bundle", "objects": []}


_RULE_FIELD = re.compile(r"^(title|id|status|level):\s*(.*)$")


def _rule_fields(path: str) -> dict:
    fields = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = _RULE_FIELD.match(line.rstrip())
                if m and m.group(1) not in fields:
                    fields[m.group(1)] = m.group(2).strip().strip("'\"")
    except OSError:
        pass
    return fields


def rules(case_name: str) -> List[dict]:
    """Sigma rules: valid ones (output/rules) and the invalid ones SigmaGen kept (output/rules_invalid)."""
    info, folder = case_info(case_name), case_dir(case_name)
    if not folder:
        return []
    published = _outputs(info, "publish_rules_output")
    rows = []
    for subfolder, validity in (("rules", "valid"), ("rules_invalid", "invalid")):
        base = os.path.join(folder, "output", subfolder)
        for path in sorted(glob.glob(os.path.join(base, "**", "*.yml"), recursive=True)):
            rel = os.path.relpath(path, folder).replace(os.sep, "/")
            sub = os.path.relpath(os.path.dirname(path), base).replace(os.sep, "/")
            entry = published.get(rel) or {}
            f = _rule_fields(path)
            rows.append({
                "title": f.get("title"),
                "level": f.get("level"),
                "validity": validity,
                "rule_status": f.get("status"),
                "source": entry.get("rule_source") or ("" if sub == "." else sub),
                "sent": entry.get("sent"),
                "queue": entry.get("queue"),
                "rule_id": f.get("id"),
                "file": rel,
            })
    return rows


def weblog(case_name: str, limit: Optional[int] = None) -> List[dict]:
    """First ``limit`` web log events parsed for SigmaGen (output/weblog/*.jsonl)."""
    folder = case_dir(case_name)
    if not folder:
        return []
    limit, rows = _cap(limit), []
    for path in sorted(glob.glob(os.path.join(folder, "output", "weblog", "*.jsonl"))):
        rel = os.path.relpath(path, folder).replace(os.sep, "/")
        for item in _json_rows(path):
            row = flatten({k: v for k, v in item.items() if k != "_raw"})
            row["file"] = rel
            rows.append(row)
            if len(rows) >= limit:
                return rows
    return rows

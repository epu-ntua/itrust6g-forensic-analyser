"""
Verification record of one forensic case: every identifier and value needed for the
integration validation table of D6.2 §3.3.5.2 (Table 3-11, FA-01 … FA-06). Used by
the /verification endpoints (routers_verification.py).

    FA-01  DOA → FA      doa_fa message: bundle, report(s), consume time, case opened
    FA-02  AITE → FA     aite.forensics_analyser.response message: id, entity, trust score
    FA-03  FA → SIEM     SIEM query (endpoint, index, window) and the case's artifact files
    FA-04  analysis      DPI events, attackers / targets, correlator indicators and sightings
    FA-05  FA → fa-rules Sigma rules generated / valid / published (AMQP message ids)
    FA-06  FA → OpenCTI  the forensic bundle imported and OpenCTI's ids for its objects

Read-only: it reads case_info.json and the files the case holds; it never runs a
stage, publishes, or writes. The only outside calls are live checks (RabbitMQ queue
counts, OpenCTI lookups by STIX id), each bounded by LIVE_TIMEOUT; a check that fails
or times out gives null and the reason.

A value that is not available is null; nothing is ever filled with a placeholder. Its
reason is kept in the section's ``null_reasons`` ({field: reason}), which feeds the
observed outcomes in status_summary but is left out of the endpoint output. In
particular x_run_ids comes only from the STIX of the message that opened the case
(see stix_run_ids): an API-started case, or a message without x_run_id, has none.

Cases created before the fields were recorded (trigger x_run_ids / message_id,
acquisition siem_query, publish_rules published_at / amqp_message_id, publish_cti
bundle_id / imported_at / imported_ids, SCO model_revision) are read from what they
do have; each such fallback is listed in ``warnings``.

All timestamps are ISO-8601 UTC ending in "Z"; ids are never shortened. ROW_COLUMNS
is the flat row layout (?format=rows) for the planned Excel export: one row per
(x_run_id, case_id, test_id), scalars only.
"""

import glob
import hashlib
import json
import os
import re
import struct
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field

from utils.utils_communication.siem_queries import SIEM_DATA_FOLDER, SIEM_QUERIES
from utils.utils_communication.stix_run_ids import extract_x_run_ids
from utils.utils_general import case_management
from utils.utils_general.case_management import FA_VERSION, read_case_info

# Seconds each live check (RabbitMQ, OpenCTI) may take before it gives null.
LIVE_TIMEOUT = float(os.getenv("VERIFICATION_LIVE_TIMEOUT", "3"))

STATUS_INTERFACE = "Interface-tested"
STATUS_FUNCTIONAL = "Functionally validated"
STATUS_PUBLICATION = "Publication tested"
STATUS_NOT_EXERCISED = "Not exercised"
TestStatus = Literal["Interface-tested", "Functionally validated", "Publication tested", "Not exercised"]

EXERCISED = "exercised"
NOT_EXERCISED = "not_exercised"

# Columns of the flat rows (?format=rows), in order. The Excel / SharePoint writer reuses
# this tuple: keep the names stable.
ROW_COLUMNS = (
    "x_run_id", "case_id", "test_id", "interface", "input_ref", "expected_outcome",
    "observed_outcome", "evidence_ref", "status", "timestamp_utc", "fa_version",
)

# test id: (interface, expected outcome)
TESTS = {
    "FA-01": ("DOA → FA (RabbitMQ doa_fa, STIX 2.1 bundle)",
              "The doa_fa bundle is consumed and a forensic case is opened with its STIX objects"),
    "FA-02": ("AITE → FA (RabbitMQ aite.forensics_analyser.response, STIX 2.1 with trust score)",
              "The AITE result is consumed and a forensic case is opened with its report"),
    "FA-03": ("FA → SIEM (query API, case time window)",
              "SIEM records of the case window are retrieved and stored in the case with the artifacts"),
    "FA-04": ("Forensic analysis (DPI, correlator, CySecBERT enrichment)",
              "Attacks, attacker and target IPs are identified and STIX Indicators / Sightings produced"),
    "FA-05": ("FA → SIEM rules (RabbitMQ fa-rules, Sigma YAML)",
              "Valid Sigma rules are generated from the indicators and published to fa-rules"),
    "FA-06": ("FA → CTI Platform (OpenCTI GraphQL, STIX 2.1 bundle)",
              "The forensic bundle is imported into OpenCTI and its objects get OpenCTI ids"),
}

SIGMA_VALIDATOR = "SigmaGen schema validator (sigmagen/sigmagen/validation/validator.py)"
SIGMA_VALIDATOR_VERSION_REASON = ("in-house schema check (Sigma required fields, logsource, detection, "
                                  "condition), not pySigma / sigma-cli; versioned with the SigmaGen image")

_CASE_NAME = re.compile(r"^Case_[a-z]+_[0-9A-Za-z_]+$")
_IPV4_PATTERN = re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'")


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class XRunIdSource(BaseModel):
    x_run_id: str
    object_type: Optional[str] = Field(None, description="STIX type of the object carrying it (bundle, report, ...)")
    object_id: Optional[str] = Field(None, description="STIX id of that object")
    where: str = Field(..., description="message (the bundle) or message.report (AITE report bundle)")


class Section(BaseModel):
    # Internal only (feeds the observed outcomes in status_summary); not in the output.
    null_reasons: Dict[str, str] = Field(default_factory=dict, exclude=True,
                                         description="Why each null field of this section is null")


class Meta(Section):
    fa_version: Optional[str] = Field(None, description="FA image (with commit tag) or version that processed the case")
    generated_at_utc: str
    case_id: str = Field(..., description="Full case folder name, e.g. Case_doa_20261019_170902_0d5d81")
    case_created_at_utc: Optional[str] = None
    trigger_type: Optional[Literal["doa", "aite"]] = Field(
        None, description="Queue that opened the case; null for cases started by the API")
    x_run_ids: List[str] = Field(default_factory=list,
                                 description="Every distinct x_run_id in the trigger message's STIX (may be empty)")
    x_run_id_source: List[XRunIdSource] = Field(default_factory=list)


class Fa01DoaTrigger(Section):
    status: Literal["exercised", "not_exercised"]
    queue: str
    input_bundle_id: Optional[str] = None
    consumed_at_utc: Optional[str] = None
    case_opened: bool = False
    baseline_object_count: Optional[int] = Field(None, description="STIX objects in the consumed bundle")
    input_report_ids: List[str] = Field(default_factory=list)


class Fa02AiteTrigger(Section):
    status: Literal["exercised", "not_exercised"]
    queue: str
    consumer_connected: Optional[bool] = Field(None, description="Live: a consumer is attached to the queue")
    messages_ready: Optional[int] = Field(None, description="Live: messages ready on the queue "
                                                            "(AMQP passive queue.declare)")
    consumed_at_utc: Optional[str] = None
    trigger_message_id: Optional[str] = Field(None, description="AMQP message_id of the consumed message")
    report_bundle_id: Optional[str] = None
    entity_id: Optional[str] = Field(None, description="STIX id of the entity the trust score is about")
    entity_name: Optional[str] = None
    trust_score: Optional[float] = None
    risk_level: Optional[str] = None


class ArtifactFile(BaseModel):
    path_in_case: str
    type: Literal["pcap", "eve", "fast", "argus", "app_log"]
    records: Optional[int] = Field(None, description="Packets (pcap), lines / rows (logs)")
    records_note: Optional[str] = None
    sha256: str


class Fa03SiemEvidence(Section):
    status: Literal["exercised", "not_exercised"]
    siem_endpoint: Optional[str] = None
    index: Optional[str] = None
    window_start_utc: Optional[str] = None
    window_end_utc: Optional[str] = None
    query_issued_at_utc: Optional[str] = None
    records_total: Optional[int] = None
    records_by_source: Dict[str, int] = Field(default_factory=dict, description="SIEM rows per pod / source")
    artifact_files: List[ArtifactFile] = Field(default_factory=list)


class IndicatorRef(BaseModel):
    stix_id: str
    pattern_type: Optional[str] = None
    attacker_ip: Optional[str] = None


class SightingRef(BaseModel):
    stix_id: str
    sighting_of_ref: Optional[str] = None


class Fa04Analysis(Section):
    status: Literal["exercised", "not_exercised"]
    dpi_analyzers: List[str] = Field(default_factory=list)
    attack_types: List[str] = Field(default_factory=list)
    dpi_payload_events: Optional[int] = None
    attacker_ips: List[str] = Field(default_factory=list)
    attacker_ip_count: int = 0
    targets: List[str] = Field(default_factory=list)
    target_count: int = 0
    indicators: List[IndicatorRef] = Field(default_factory=list)
    sightings: List[SightingRef] = Field(default_factory=list)
    enrichment_model: Optional[str] = None
    enrichment_model_version: Optional[str] = None


class SigmaRule(BaseModel):
    sigma_rule_id: Optional[str] = None
    title: Optional[str] = None
    rule_source: str = Field(..., description="dpi (correlator indicators), frigate_llm or frigate_template")
    source_indicator_id: Optional[str] = None
    valid: bool
    validation_error: Optional[str] = None
    rule_file: Optional[str] = Field(None, description="output/rules/... file (valid rules only)")
    published: bool = False
    published_at_utc: Optional[str] = None
    amqp_message_id: Optional[str] = None


class Fa05Sigma(Section):
    status: Literal["exercised", "not_exercised"]
    queue: str
    rules: List[SigmaRule] = Field(default_factory=list)
    rules_generated: int = 0
    rules_valid: int = 0
    rules_published: int = 0
    validator: str = SIGMA_VALIDATOR
    validator_version: Optional[str] = None
    rules_queue_consumers: Optional[int] = Field(None, description="Live: consumers on fa-rules")
    siem_ingestion: Literal["not_exercised", "confirmed"] = "not_exercised"
    siem_ingestion_note: str = ""


class OpenCtiId(BaseModel):
    stix_id: str
    opencti_internal_id: Optional[str] = None
    entity_type: Optional[str] = None
    action: Optional[Literal["created", "extended"]] = None


class Fa06Cti(Section):
    status: Literal["exercised", "not_exercised"]
    opencti_url: Optional[str] = None
    forensic_bundle_id: Optional[str] = None
    forensic_report_id: Optional[str] = None
    imported_at_utc: Optional[str] = None
    import_status: Literal["imported", "failed", "not_sent"] = "not_sent"
    import_error: Optional[str] = None
    opencti_ids: List[OpenCtiId] = Field(default_factory=list)
    linked_incident_id: Optional[str] = None


class TestSummary(BaseModel):
    test_id: str
    status: TestStatus
    observed: str = Field(..., description="One line for the table's observed-outcome cell")
    interface: str
    expected_outcome: str
    input_ref: Optional[str] = None
    evidence_ref: Optional[str] = None
    timestamp_utc: Optional[str] = None


class VerificationRecord(BaseModel):
    meta: Meta
    fa_01_doa_trigger: Fa01DoaTrigger
    fa_02_aite_trigger: Fa02AiteTrigger
    fa_03_siem_evidence: Fa03SiemEvidence
    fa_04_analysis: Fa04Analysis
    fa_05_sigma: Fa05Sigma
    fa_06_cti: Fa06Cti
    status_summary: Dict[str, TestSummary]
    warnings: List[str] = Field(default_factory=list)


class VerificationRow(BaseModel):
    """One (x_run_id, case_id, test_id) row: scalars only, columns = ROW_COLUMNS."""
    x_run_id: Optional[str]
    case_id: str
    test_id: str
    interface: str
    input_ref: Optional[str]
    expected_outcome: str
    observed_outcome: str
    evidence_ref: Optional[str]
    status: TestStatus
    timestamp_utc: Optional[str]
    fa_version: Optional[str]


class CaseListItem(BaseModel):
    case_id: str
    origin: Optional[str] = None
    trigger_type: Optional[Literal["doa", "aite"]] = None
    x_run_ids: List[str] = Field(default_factory=list)
    created_at_utc: Optional[str] = None


assert tuple(VerificationRow.model_fields) == ROW_COLUMNS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def iso_z(value: Any) -> Optional[str]:
    """An ISO-8601 time (or epoch seconds) as UTC ending in "Z"; naive times are UTC. None if unparsable."""
    if value in (None, ""):
        return None
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value, timezone.utc)
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, OSError, OverflowError):
        return None
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _now_z() -> str:
    return iso_z(datetime.now(timezone.utc))


_live_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="verification-live")


def _live(fn: Callable[[], Any], what: str) -> Tuple[Any, Optional[str]]:
    """Run a live check with LIVE_TIMEOUT: (result, None) or (None, reason)."""
    try:
        return _live_pool.submit(fn).result(timeout=LIVE_TIMEOUT), None
    except FutureTimeout:
        return None, f"{what}: no answer within {LIVE_TIMEOUT:g}s"
    except Exception as e:
        return None, f"{what}: {type(e).__name__}: {e}"


def _load_json(case_dir: str, rel: Optional[str]) -> Any:
    if not rel:
        return None
    try:
        with open(os.path.join(case_dir, rel), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _read_jsonl(path: str) -> List[dict]:
    rows = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    except OSError:
        pass
    return rows


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _count_lines(path: str) -> int:
    with open(path, "rb") as f:
        return sum(1 for line in f if line.strip())


def _pcap_packets(path: str) -> Optional[int]:
    """Packets of a classic libpcap file (walks the record headers); None for pcapng / unknown."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            return None
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            return None
        count = 0
        while True:
            record = f.read(16)
            if len(record) < 16:
                return count
            incl_len = struct.unpack(endian + "I", record[8:12])[0]
            f.seek(incl_len, os.SEEK_CUR)
            count += 1


def resolve_case(case_id: str) -> Tuple[str, dict]:
    """(case folder, case_info) of a case named exactly ``case_id``; FileNotFoundError otherwise."""
    if not _CASE_NAME.match(case_id or ""):
        raise FileNotFoundError(f"Not a case id: {case_id!r} (expected Case_<origin>_<timestamp>[_<id>])")
    case_dir = os.path.join(case_management.DATA_PROCESSING, case_id)
    if not os.path.isfile(os.path.join(case_dir, case_management.CASE_INFO_FILE)):
        raise FileNotFoundError(f"Case not found: {case_id}")
    return case_dir, read_case_info(case_id)


def trigger_type_of(info: dict) -> Optional[str]:
    """doa / aite when a queue message opened the case, else None."""
    trigger = info.get("trigger") or {}
    if trigger.get("type") == "rabbitmq" and info.get("origin") in ("doa", "aite"):
        return info["origin"]
    return None


def _saved_message(case_dir: str, info: dict) -> Any:
    """The trigger message as the case saved it: doa its STIX bundle, aite the raw message."""
    trigger = info.get("trigger") or {}
    return _load_json(case_dir, trigger.get("stix_path") or trigger.get("message_path"))


def case_x_run_ids(case_dir: str, info: dict) -> Tuple[List[str], List[dict], List[str]]:
    """
    (x_run_ids, x_run_id_source, warnings) of a case: what the consumer recorded in the
    trigger; for cases from before that, read again from the saved message. Never the
    case id or the trigger's run_id (a file-name key that may be a hash).
    """
    trigger = info.get("trigger") or {}
    kind = trigger_type_of(info)
    if kind is None:
        return [], [], [f"x_run_ids empty: the case was not opened by a queue message "
                        f"(trigger {trigger.get('type')!r}), so there is no upstream run id"]
    if "x_run_ids" in trigger:
        ids, sources = list(trigger["x_run_ids"]), list(trigger.get("x_run_id_source") or [])
        warnings = [] if ids else ["x_run_ids empty: the trigger message carried no x_run_id "
                                   "(bundle or objects)"]
        return ids, sources, warnings
    found = extract_x_run_ids(_saved_message(case_dir, info))
    warnings = ["x_run_ids read again from the saved message: the case predates x_run_id recording"
                + ("; a bundle-level x_run_id of the doa_fa bundle was not saved, only the objects'"
                   if kind == "doa" else "")]
    if not found["x_run_ids"]:
        warnings.append("x_run_ids empty: no x_run_id in the saved message")
    return found["x_run_ids"], found["x_run_id_source"], warnings


def _stage_time(info: dict, stage: str) -> Optional[str]:
    return iso_z(((info.get("pipeline_status") or {}).get(stage) or {}).get("generated_at"))


def _stage_state(info: dict, stage: str) -> Optional[str]:
    return ((info.get("pipeline_status") or {}).get(stage) or {}).get("state")


def _sco_state(info: dict) -> Optional[str]:
    """The SCO classifier's state: a step of the stix_builder stage, or (cases from
    before the STIX Builder) its own stage."""
    status = info.get("pipeline_status") or {}
    step = (((status.get("stix_builder") or {}).get("steps") or {}).get("sco_classifier") or {}).get("state")
    return step or _stage_state(info, "sco_classifier")


def _join(values) -> Optional[str]:
    values = [str(v) for v in values if v]
    return ";".join(values) if values else None


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _queue_name(channel: str) -> str:
    # Imported here: the consumer module pulls in the whole pipeline.
    from utils.utils_communication.rabbitmq_communication import CHANNELS
    return CHANNELS[channel].queue


def fa01_doa(case_dir: str, info: dict, warnings: List[str]) -> Fa01DoaTrigger:
    trigger = info.get("trigger") or {}
    queue = _queue_name("doa")
    if trigger_type_of(info) != "doa":
        return Fa01DoaTrigger(status=NOT_EXERCISED, queue=queue, null_reasons={
            "all": f"case not opened by a doa_fa message (origin {info.get('origin')!r}, "
                   f"trigger {trigger.get('type')!r})"})
    s = Fa01DoaTrigger(status=EXERCISED, queue=trigger.get("queue") or queue, case_opened=True,
                       input_bundle_id=trigger.get("bundle_id"),
                       consumed_at_utc=iso_z(trigger.get("received_at")),
                       baseline_object_count=trigger.get("object_count"))
    if "report_ids" in trigger:
        s.input_report_ids = list(trigger["report_ids"])
    else:
        bundle = _saved_message(case_dir, info) or {}
        s.input_report_ids = [o["id"] for o in bundle.get("objects", [])
                              if isinstance(o, dict) and o.get("type") == "report" and o.get("id")]
        warnings.append("FA-01 input_report_ids read from the saved bundle (case predates their recording)")
    if not s.input_bundle_id:
        s.null_reasons["input_bundle_id"] = ("the message had no bundle id (a bare list of objects or a "
                                             "wrapper), or the case predates bundle_id recording")
    if s.baseline_object_count is None:
        s.null_reasons["baseline_object_count"] = "object count not recorded (acquisition did not finish)"
    return s


def _trust_score(objects: List[dict]) -> Tuple[Optional[dict], Optional[dict]]:
    score = next((o for o in objects if o.get("type") == "x-trust-score"), None)
    identity = next((o for o in objects if o.get("type") == "identity"), None)
    return score, identity


def fa02_aite(case_dir: str, info: dict, live: bool, warnings: List[str]) -> Fa02AiteTrigger:
    trigger = info.get("trigger") or {}
    queue = _queue_name("aite")
    if trigger_type_of(info) != "aite":
        return Fa02AiteTrigger(status=NOT_EXERCISED, queue=queue, null_reasons={
            "all": f"case not opened by an AITE message (origin {info.get('origin')!r}, "
                   f"trigger {trigger.get('type')!r})"})
    s = Fa02AiteTrigger(status=EXERCISED, queue=trigger.get("queue") or queue,
                        consumed_at_utc=iso_z(trigger.get("received_at")))
    if "message_id" in trigger:
        s.trigger_message_id = trigger["message_id"]
        if not s.trigger_message_id:
            s.null_reasons["trigger_message_id"] = "the AMQP message had no message_id"
    else:
        s.null_reasons["trigger_message_id"] = ("AMQP message_id not recorded for this case (predates it); "
                                                "trigger.run_id is a derived file-name key, not the message id")

    message = _saved_message(case_dir, info)
    report = message.get("report") if isinstance(message, dict) else None
    if isinstance(report, str):
        try:
            report = json.loads(report)
        except json.JSONDecodeError:
            report = None
    if isinstance(report, dict):
        s.report_bundle_id = report.get("id")
        objects = [o for o in report.get("objects", []) if isinstance(o, dict)]
        score, identity = _trust_score(objects)
        if score:
            s.trust_score = score.get("score")
            s.risk_level = score.get("risk_level")
            ref = next((v for k, v in score.items() if k.endswith("_ref") and isinstance(v, str)), None)
            s.entity_id = ref or (identity or {}).get("id")
        if identity:
            s.entity_name = identity.get("name")
            s.entity_id = s.entity_id or identity.get("id")
        if s.trust_score is None:
            s.null_reasons["trust_score"] = "no x-trust-score object in the AITE report"
        if s.entity_id is None:
            s.null_reasons["entity_id"] = "no x-trust-score reference or identity in the AITE report"
    else:
        reason = "the saved AITE message has no parsable report bundle"
        for f in ("report_bundle_id", "entity_id", "trust_score"):
            s.null_reasons[f] = reason

    if live:
        from utils.utils_communication.rabbitmq import get_queue_status
        status, error = _live(lambda: get_queue_status(s.queue), "RabbitMQ")
        if status:
            s.consumer_connected = status["consumer_count"] > 0
            s.messages_ready = status["message_count"]
        else:
            reason = error or "RabbitMQ: broker unreachable or queue missing"
            s.null_reasons.update(consumer_connected=reason, messages_ready=reason)
    else:
        s.null_reasons.update(consumer_connected="live checks off (live=false)",
                              messages_ready="live checks off (live=false)")
    return s


def _artifact_type(rel: str) -> Optional[str]:
    name = os.path.basename(rel).lower()
    group = rel.split("/", 1)[0]
    if group == "pcap" or name.endswith((".pcap", ".pcapng")):
        return "pcap"
    if group == SIEM_DATA_FOLDER or name.endswith("-logs.txt"):
        return "app_log"
    if "argus" in name:
        return "argus"
    if "eve" in name and name.endswith(".json"):
        return "eve"
    if "fast" in name and name.endswith(".log"):
        return "fast"
    return None


def _artifact(case_dir: str, rel: str, kind: str) -> Optional[ArtifactFile]:
    path = os.path.join(case_dir, rel)
    if not os.path.isfile(path):
        return None
    records, note = None, None
    try:
        if kind == "pcap":
            records = _pcap_packets(path)
            if records is None:
                note = "packet count not computed (pcapng or unknown capture format)"
        elif rel.endswith(".json") and kind == "app_log":
            rows = _load_json(case_dir, rel)
            records = len(rows) if isinstance(rows, list) else None
        else:
            records = _count_lines(path)
            if kind == "argus" and rel.endswith(".csv") and records:
                records -= 1  # header line
    except OSError as e:
        note = f"could not read: {e}"
    return ArtifactFile(path_in_case=rel, type=kind, records=records, records_note=note, sha256=_sha256(path))


def fa03_siem(case_dir: str, info: dict, warnings: List[str]) -> Fa03SiemEvidence:
    downloaded = info.get("downloaded_data") or {}
    details = ((info.get("pipeline_status") or {}).get("acquisition") or {}).get("details") or {}
    query = details.get("siem_query") or {}
    note = details.get("siem")
    siem_files = list(downloaded.get(SIEM_DATA_FOLDER) or [])

    artifacts = []
    for group, rels in downloaded.items():
        for rel in (rels if isinstance(rels, list) else [rels]):
            kind = _artifact_type(str(rel))
            if kind:
                a = _artifact(case_dir, str(rel), kind)
                if a:
                    artifacts.append(a)

    s = Fa03SiemEvidence(status=EXERCISED if siem_files else NOT_EXERCISED, artifact_files=artifacts)
    if not siem_files:
        reason = note or "no SIEM data in the case (its source does not query the SIEM)"
        for f in ("siem_endpoint", "index", "window_start_utc", "window_end_utc",
                  "query_issued_at_utc", "records_total"):
            s.null_reasons[f] = reason
        return s

    s.siem_endpoint = query.get("endpoint")
    if not s.siem_endpoint:
        s.null_reasons["siem_endpoint"] = "SIEM endpoint not recorded for this case (predates siem_query)"
    queries = query.get("queries")
    if not queries:
        names = {os.path.splitext(os.path.basename(r))[0] for r in siem_files}
        queries = {n: q for n, q in SIEM_QUERIES.items() if n in names}
        warnings.append("FA-03 index taken from the current SIEM_QUERIES (queries not recorded for this case)")
    indexes = sorted({m.group(1) for q in queries.values() for m in [re.search(r"\bFROM\s+(\S+)", q)] if m})
    s.index = ";".join(indexes) or None
    if not s.index:
        s.null_reasons["index"] = "no FROM <index> in the SIEM queries"

    if query.get("window_start"):
        s.window_start_utc, s.window_end_utc = iso_z(query["window_start"]), iso_z(query["window_end"])
        s.query_issued_at_utc = iso_z(query.get("issued_at"))
    else:
        m = re.search(r"window (\S+) to (\S+)\)", note or "")
        if m:
            s.window_start_utc, s.window_end_utc = iso_z(m.group(1)), iso_z(m.group(2))
            # fetch_siem takes "now" as the window end right before issuing the queries.
            s.query_issued_at_utc = s.window_end_utc
            warnings.append("FA-03 window read from the acquisition note and query_issued_at_utc taken as "
                            "the window end (the queries are issued at the window end); case predates siem_query")
        else:
            for f in ("window_start_utc", "window_end_utc", "query_issued_at_utc"):
                s.null_reasons[f] = "SIEM window not recorded for this case"

    by_source, total = Counter(), 0
    for rel in siem_files:
        rows = _load_json(case_dir, rel)
        if not isinstance(rows, list):
            continue
        total += len(rows)
        name = os.path.splitext(os.path.basename(rel))[0]
        for row in rows:
            by_source[str(row.get("pod_name") or name) if isinstance(row, dict) else name] += 1
    s.records_total = total
    s.records_by_source = dict(by_source)
    return s


def fa04_analysis(case_dir: str, info: dict) -> Fa04Analysis:
    dpi_out = info.get("dpi_output") or {}
    corr_out = info.get("correlator_output") or {}
    s = Fa04Analysis(status=EXERCISED if (dpi_out or corr_out) else NOT_EXERCISED)

    events = []
    for entry in dpi_out.values():
        if entry.get("attack_type") and entry["attack_type"] not in s.dpi_analyzers:
            s.dpi_analyzers.append(entry["attack_type"])
        if entry.get("jsonl_path"):
            events.extend(_read_jsonl(os.path.join(case_dir, entry["jsonl_path"])))
    if dpi_out:
        s.dpi_payload_events = len(events)
        s.attack_types = sorted({str(e["attack_type"]) for e in events if e.get("attack_type")})
        s.attacker_ips = sorted({str(e["src_ip"]) for e in events if e.get("src_ip")})
        s.targets = sorted({str((e.get("dpi_evidence") or {}).get("target_ip") or e.get("dst_ip"))
                            for e in events
                            if (e.get("dpi_evidence") or {}).get("target_ip") or e.get("dst_ip")})
    else:
        s.null_reasons["dpi_payload_events"] = (f"no DPI output (dpi stage "
                                                f"{_stage_state(info, 'dpi') or 'not run'})")
    s.attacker_ip_count, s.target_count = len(s.attacker_ips), len(s.targets)

    for rel in corr_out:
        bundle = _load_json(case_dir, rel) or {}
        for o in bundle.get("objects", []) if isinstance(bundle, dict) else []:
            if o.get("type") == "indicator":
                m = _IPV4_PATTERN.search(o.get("pattern") or "")
                s.indicators.append(IndicatorRef(stix_id=o["id"], pattern_type=o.get("pattern_type"),
                                                 attacker_ip=m.group(1) if m else None))
            elif o.get("type") == "sighting":
                s.sightings.append(SightingRef(stix_id=o["id"], sighting_of_ref=o.get("sighting_of_ref")))

    sco = [e for e in (info.get("sco_classifier_output") or {}).values() if isinstance(e, dict)]
    if sco:
        s.enrichment_model = next((e["model"] for e in sco if e.get("model")), None)
        if not s.enrichment_model:
            from utils.utils_cysecbert.sco_indicator_classifier import SCOIndicatorClassifier
            s.enrichment_model = SCOIndicatorClassifier.DEFAULT_MODEL
        s.enrichment_model_version = next((e["model_revision"] for e in sco if e.get("model_revision")), None)
        if not s.enrichment_model_version:
            s.null_reasons["enrichment_model_version"] = (
                "CySecBERT is not pinned (Hugging Face, latest at load) and the loaded revision was not "
                "recorded for this case")
    else:
        reason = (f"SCO classifier produced no output (stage {_sco_state(info) or 'not run'}"
                  f"; no STIX cyber-observables in the case's STIX)")
        s.null_reasons.update(enrichment_model=reason, enrichment_model_version=reason)
    return s


def fa05_sigma(case_dir: str, info: dict, live: bool, warnings: List[str]) -> Fa05Sigma:
    from utils.utils_communication.rabbitmq_communication import (
        RULES_FOLDER, RULES_QUEUE, _rule_file_name, _rule_source, sigma_rule_id,
    )
    published = info.get("publish_rules_output") or {}
    s = Fa05Sigma(status=NOT_EXERCISED, queue=RULES_QUEUE,
                  null_reasons={"validator_version": SIGMA_VALIDATOR_VERSION_REASON})
    legacy_times = False
    for rel in info.get("sigmagen_output") or {}:
        entries = _load_json(case_dir, rel)
        saved = 0
        for entry in entries if isinstance(entries, list) else []:
            if entry.get("duplicate_of"):
                continue  # repeats another indicator's rules; never published
            for rule in entry.get("rules", []):
                r = SigmaRule(sigma_rule_id=sigma_rule_id(rule.get("yaml", "")), title=rule.get("title"),
                              rule_source=_rule_source(rel), source_indicator_id=entry.get("indicator_id"),
                              valid=bool(rule.get("valid")),
                              validation_error="; ".join(rule.get("validation_errors") or []) or None)
                if r.valid:
                    saved += 1
                    r.rule_file = f"{RULES_FOLDER}/{_rule_file_name(rel, saved)}"
                    pub = published.get(r.rule_file) or {}
                    r.published = bool(pub.get("sent"))
                    r.sigma_rule_id = pub.get("sigma_rule_id") or r.sigma_rule_id
                    if r.published:
                        r.amqp_message_id = pub.get("amqp_message_id")
                        r.published_at_utc = iso_z(pub.get("published_at"))
                        if not r.published_at_utc and pub.get("generated_at"):
                            r.published_at_utc, legacy_times = iso_z(pub["generated_at"]), True
                s.rules.append(r)
    if legacy_times:
        warnings.append("FA-05 published_at_utc of some rules is the time their publish was recorded "
                        "(right after sending); the case predates published_at")
    if any(r.published and not r.amqp_message_id for r in s.rules):
        s.null_reasons["rules[].amqp_message_id"] = ("rules published before the FA set an AMQP message_id "
                                                     "were sent without one")
    s.rules_generated = len(s.rules)
    s.rules_valid = sum(r.valid for r in s.rules)
    s.rules_published = sum(r.published for r in s.rules)
    if s.rules_generated:
        s.status = EXERCISED
    else:
        s.null_reasons["rules"] = f"no Sigma rules (sigmagen stage {_stage_state(info, 'sigmagen') or 'not run'})"

    if live and s.rules_published:
        from utils.utils_communication.rabbitmq import get_queue_status
        status, error = _live(lambda: get_queue_status(RULES_QUEUE), "RabbitMQ")
        if status:
            s.rules_queue_consumers = status["consumer_count"]
        else:
            s.null_reasons["rules_queue_consumers"] = error or "RabbitMQ: broker unreachable or queue missing"
    elif not live:
        s.null_reasons["rules_queue_consumers"] = "live checks off (live=false)"
    else:
        s.null_reasons["rules_queue_consumers"] = "no rule published, not checked"
    consumers = ("" if s.rules_queue_consumers is None
                 else f"{s.rules_queue_consumers} consumer(s) on {RULES_QUEUE} now; ")
    s.siem_ingestion_note = (consumers + "the FA cannot see whether the SIEM loaded the rules: "
                             "needs confirmation from the SIEM side")
    return s


def _opencti_action(created_at: Optional[str], imported_at: Optional[str],
                    duration: Optional[float]) -> Optional[str]:
    """created: OpenCTI created the entity during this import; extended: it existed before."""
    created_at = iso_z(created_at)
    if not (created_at and imported_at):
        return None
    created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    imported = datetime.fromisoformat(imported_at.replace("Z", "+00:00"))
    margin = timedelta(seconds=(duration or 0) + 5)
    if created < imported - margin:
        return "extended"
    if created <= imported + timedelta(seconds=5):
        return "created"
    return None  # created after this import: deleted and created again since


def fa06_cti(case_dir: str, info: dict, live: bool, warnings: List[str]) -> Fa06Cti:
    published = info.get("publish_cti_output") or {}
    if not published:
        return Fa06Cti(status=NOT_EXERCISED, null_reasons={
            "all": f"nothing sent to OpenCTI (publish_cti stage {_stage_state(info, 'publish_cti') or 'not run'}; "
                   f"it sends the STIX Builder's case bundle)"})
    rel, entry = next(iter(published.items()))
    if entry.get("bundle_written") is False:  # recorded: nothing to send
        return Fa06Cti(status=NOT_EXERCISED, null_reasons={
            "all": f"nothing sent to OpenCTI: {entry.get('reason') or 'nothing to send'}"})
    bundle = _load_json(case_dir, rel) or {}
    report = next((o for o in bundle.get("objects", []) if o.get("type") == "report"), {})
    s = Fa06Cti(status=EXERCISED, opencti_url=entry.get("opencti_url"),
                forensic_bundle_id=entry.get("bundle_id") or bundle.get("id"),
                forensic_report_id=entry.get("report_id"),
                import_status="imported" if entry.get("sent") else "failed",
                import_error=entry.get("error"))
    if not entry.get("bundle_id") and s.forensic_bundle_id:
        warnings.append(f"FA-06 forensic_bundle_id read from the saved bundle {rel} (case predates bundle_id)")
    if entry.get("sent"):
        s.imported_at_utc = iso_z(entry.get("imported_at"))
        if not s.imported_at_utc:
            s.imported_at_utc = iso_z(entry.get("generated_at"))
            warnings.append("FA-06 imported_at_utc is the time the import was recorded (right after it); "
                            "the case predates imported_at")
    else:
        s.null_reasons["imported_at_utc"] = f"import failed: {entry.get('error')}"

    links = entry.get("input_report_ids") or report.get("x_input_report_ids") or []
    s.linked_incident_id = links[0] if links else None
    if len(links) > 1:
        warnings.append(f"FA-06 the forensic report links {len(links)} input reports: {', '.join(links)}")
    if not links:
        s.null_reasons["linked_incident_id"] = ("the forensic report does not reference an input report "
                                                "(API case, no report in the message, or predates x_input_report_ids)")

    if "imported_ids" in entry:
        stix_ids = [i["stix_id"] for i in entry["imported_ids"] if i.get("stix_id")]
    else:
        stix_ids = [o["id"] for o in bundle.get("objects", []) if o.get("id")]
        if stix_ids:
            warnings.append("FA-06 opencti_ids list the objects of the saved bundle (what OpenCTI imported "
                            "was not recorded for this case)")
    s.opencti_ids = [OpenCtiId(stix_id=i) for i in dict.fromkeys(stix_ids)]

    if not entry.get("sent"):
        s.null_reasons["opencti_ids[]"] = "not imported"
    elif not live:
        s.null_reasons["opencti_ids[]"] = "live checks off (live=false)"
    elif s.opencti_ids:
        from utils.utils_communication.opencti import lookup_stix_ids
        found, error = _live(lambda: lookup_stix_ids([o.stix_id for o in s.opencti_ids], timeout=LIVE_TIMEOUT),
                             "OpenCTI")
        if found is None:
            s.null_reasons["opencti_ids[]"] = error
        else:
            duration = ((info.get("pipeline_status") or {}).get("publish_cti") or {}).get("duration_seconds")
            for o in s.opencti_ids:
                hit = found.get(o.stix_id)
                if hit:
                    o.opencti_internal_id, o.entity_type = hit["internal_id"], hit["entity_type"]
                    o.action = _opencti_action(hit.get("created_at"), s.imported_at_utc, duration)
            if any(found.get(o.stix_id) is None for o in s.opencti_ids):
                s.null_reasons["opencti_ids[].opencti_internal_id"] = "OpenCTI does not know some of the STIX ids"
    return s


# ---------------------------------------------------------------------------
# Status summary
# ---------------------------------------------------------------------------

def _summary(test_id: str, status: str, observed: str, input_ref=None, evidence_ref=None,
             timestamp=None) -> TestSummary:
    interface, expected = TESTS[test_id]
    return TestSummary(test_id=test_id, status=status, observed=observed, interface=interface,
                       expected_outcome=expected, input_ref=input_ref, evidence_ref=evidence_ref,
                       timestamp_utc=timestamp)


def status_summary(case_id: str, info: dict, f1: Fa01DoaTrigger, f2: Fa02AiteTrigger, f3: Fa03SiemEvidence,
                   f4: Fa04Analysis, f5: Fa05Sigma, f6: Fa06Cti) -> Dict[str, TestSummary]:
    """
    Each test's status, from the sections:
      FA-01/02  Not exercised: other trigger. Functionally validated: consumed, case acquired
                and pipeline done. Interface-tested: consumed and case opened, but acquisition
                or the pipeline failed.
      FA-03     Not exercised: no SIEM data. Functionally validated: records retrieved.
                Interface-tested: the query answered with 0 records.
      FA-04     Not exercised: no DPI / correlator output. Functionally validated: indicators
                produced. Interface-tested: the stages ran without producing an indicator.
      FA-05     Publication tested: a rule sent to fa-rules. Functionally validated: valid rules,
                none sent. Interface-tested: rules generated, none valid. Not exercised: none.
      FA-06     Publication tested: imported into OpenCTI. Not exercised: not sent, or failed.
    """
    trigger = info.get("trigger") or {}
    overall = _stage_state(info, "overall")
    acquired = _stage_state(info, "acquisition") == "done"
    failed = ((info.get("pipeline_status") or {}).get("overall") or {}).get("failed_stages") or []
    pipeline = "pipeline done" if overall == "done" else (
        f"pipeline {overall}" + (f" (failed: {', '.join(failed)})" if failed else ""))
    out = {}

    if f1.status == EXERCISED:
        out["FA-01"] = _summary(
            "FA-01", STATUS_FUNCTIONAL if acquired and overall == "done" else STATUS_INTERFACE,
            f"Bundle {f1.input_bundle_id or '(no bundle id)'} consumed from {f1.queue} at {f1.consumed_at_utc}; "
            f"case {case_id} opened with {f1.baseline_object_count} STIX objects"
            f"{' (report ' + ', '.join(f1.input_report_ids) + ')' if f1.input_report_ids else ''}; "
            f"{'acquisition done' if acquired else 'acquisition failed'}, {pipeline}",
            f1.input_bundle_id, trigger.get("stix_path"), f1.consumed_at_utc)
    else:
        out["FA-01"] = _summary("FA-01", STATUS_NOT_EXERCISED, f"Case not opened by a {f1.queue} message")

    if f2.status == EXERCISED:
        out["FA-02"] = _summary(
            "FA-02", STATUS_FUNCTIONAL if acquired and overall == "done" else STATUS_INTERFACE,
            f"AITE message {f2.trigger_message_id or '(no message id)'} consumed from {f2.queue} at "
            f"{f2.consumed_at_utc}; entity {f2.entity_name or f2.entity_id}, trust score {f2.trust_score}"
            f"{' (' + f2.risk_level + ')' if f2.risk_level else ''}; case {case_id} opened; {pipeline}",
            f2.trigger_message_id or f2.report_bundle_id, trigger.get("message_path"), f2.consumed_at_utc)
    else:
        out["FA-02"] = _summary("FA-02", STATUS_NOT_EXERCISED, f"Case not opened by an AITE message ({f2.queue})")

    siem_paths = [a.path_in_case for a in f3.artifact_files if a.path_in_case.startswith(f"{SIEM_DATA_FOLDER}/")]
    if f3.status == EXERCISED:
        out["FA-03"] = _summary(
            "FA-03", STATUS_FUNCTIONAL if f3.records_total else STATUS_INTERFACE,
            f"{f3.records_total} SIEM records from {f3.index} for {f3.window_start_utc} – {f3.window_end_utc} "
            f"({', '.join(f'{k}: {v}' for k, v in f3.records_by_source.items()) or 'no rows'}); "
            f"{len(f3.artifact_files)} artifact files stored with SHA-256",
            f"{f3.index} {f3.window_start_utc}/{f3.window_end_utc}", _join(siem_paths), f3.query_issued_at_utc)
    else:
        out["FA-03"] = _summary("FA-03", STATUS_NOT_EXERCISED,
                                f"No SIEM query for this case: {f3.null_reasons.get('records_total')}",
                                evidence_ref=_join(a.path_in_case for a in f3.artifact_files))

    corr = list(info.get("correlator_output") or {})
    if f4.status == EXERCISED:
        out["FA-04"] = _summary(
            "FA-04", STATUS_FUNCTIONAL if f4.indicators else STATUS_INTERFACE,
            f"{f4.dpi_payload_events} DPI payload events ({', '.join(f4.attack_types) or 'none'}) from "
            f"{f4.attacker_ip_count} attacker IP(s) against {f4.target_count} target(s); "
            f"{len(f4.indicators)} indicators, {len(f4.sightings)} sightings"
            f"{'; enrichment ' + f4.enrichment_model if f4.enrichment_model else ''}",
            _join((info.get("downloaded_data") or {}).get("pcap") or []), _join(corr),
            _stage_time(info, "correlator"))
    else:
        out["FA-04"] = _summary("FA-04", STATUS_NOT_EXERCISED,
                                f"No DPI or correlator output (pipeline {overall or 'not run'})")

    if f5.rules_published:
        status = STATUS_PUBLICATION
    elif f5.rules_valid:
        status = STATUS_FUNCTIONAL
    elif f5.rules_generated:
        status = STATUS_INTERFACE
    else:
        status = STATUS_NOT_EXERCISED
    times = sorted(r.published_at_utc for r in f5.rules if r.published_at_utc)
    out["FA-05"] = _summary(
        "FA-05", status,
        (f"{f5.rules_valid}/{f5.rules_generated} Sigma rules valid ({f5.validator.split(' (')[0]}), "
         f"{f5.rules_published} published to {f5.queue}; SIEM ingestion not exercised")
        if f5.rules_generated else f"No Sigma rules: {f5.null_reasons.get('rules')}",
        _join(dict.fromkeys(r.source_indicator_id for r in f5.rules)),
        _join(r.rule_file for r in f5.rules if r.published) or _join(info.get("sigmagen_output") or {}),
        times[-1] if times else None)

    if f6.import_status == "imported":
        known = sum(1 for o in f6.opencti_ids if o.opencti_internal_id)
        actions = Counter(o.action for o in f6.opencti_ids if o.action)
        out["FA-06"] = _summary(
            "FA-06", STATUS_PUBLICATION,
            f"Bundle {f6.forensic_bundle_id} imported into OpenCTI at {f6.imported_at_utc}: "
            f"{len(f6.opencti_ids)} objects"
            + (f", {known} found in OpenCTI" if known else "")
            + (f" ({', '.join(f'{v} {k}' for k, v in actions.items())})" if actions else ""),
            f6.forensic_bundle_id, _join(info.get("publish_cti_output") or {}), f6.imported_at_utc)
    else:
        out["FA-06"] = _summary(
            "FA-06", STATUS_NOT_EXERCISED,
            f"OpenCTI import failed: {f6.import_error}" if f6.import_status == "failed"
            else f"Nothing sent to OpenCTI: {f6.null_reasons.get('all')}",
            f6.forensic_bundle_id, _join(info.get("publish_cti_output") or {}))
    return out


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def build_record(case_id: str, live: bool = True) -> VerificationRecord:
    """The verification record of one case (FileNotFoundError if it does not exist)."""
    case_dir, info = resolve_case(case_id)
    trigger = info.get("trigger") or {}
    warnings: List[str] = []
    x_run_ids, sources, run_warnings = case_x_run_ids(case_dir, info)
    warnings.extend(run_warnings)

    meta = Meta(fa_version=trigger.get("fa_version") or FA_VERSION, generated_at_utc=_now_z(),
                case_id=case_id, case_created_at_utc=iso_z(info.get("created_at")),
                trigger_type=trigger_type_of(info), x_run_ids=x_run_ids,
                x_run_id_source=[XRunIdSource(**{k: s.get(k) for k in XRunIdSource.model_fields})
                                 for s in sources])
    if not trigger.get("fa_version"):
        if FA_VERSION:
            warnings.append("fa_version is the running service's: the case predates its recording")
        else:
            meta.null_reasons["fa_version"] = "FA_VERSION / FA_IMAGE not set in this environment"
    if meta.trigger_type is None:
        meta.null_reasons["trigger_type"] = f"case started by the API (trigger {trigger.get('type')!r})"

    f1 = fa01_doa(case_dir, info, warnings)
    f2 = fa02_aite(case_dir, info, live, warnings)
    f3 = fa03_siem(case_dir, info, warnings)
    f4 = fa04_analysis(case_dir, info)
    f5 = fa05_sigma(case_dir, info, live, warnings)
    f6 = fa06_cti(case_dir, info, live, warnings)
    return VerificationRecord(meta=meta, fa_01_doa_trigger=f1, fa_02_aite_trigger=f2, fa_03_siem_evidence=f3,
                              fa_04_analysis=f4, fa_05_sigma=f5, fa_06_cti=f6,
                              status_summary=status_summary(case_id, info, f1, f2, f3, f4, f5, f6),
                              warnings=warnings)


def to_rows(record: VerificationRecord) -> List[VerificationRow]:
    """The record as flat rows: one per (x_run_id, test_id); x_run_id null when the case has none."""
    rows = []
    for x_run_id in record.meta.x_run_ids or [None]:
        for test_id, t in record.status_summary.items():
            rows.append(VerificationRow(
                x_run_id=x_run_id, case_id=record.meta.case_id, test_id=test_id, interface=t.interface,
                input_ref=t.input_ref, expected_outcome=t.expected_outcome, observed_outcome=t.observed,
                evidence_ref=t.evidence_ref, status=t.status, timestamp_utc=t.timestamp_utc,
                fa_version=record.meta.fa_version))
    return rows


def list_cases(limit: int = 50, origin: Optional[str] = None) -> List[CaseListItem]:
    """The newest cases (all origins, or ``origin``) with their x_run_ids."""
    names = []
    for path in glob.glob(os.path.join(case_management.DATA_PROCESSING, "Case_*")):
        name = os.path.basename(path)
        case_origin, sep, stamp = name[len("Case_"):].partition("_")
        if (sep and case_origin in case_management.CASE_ORIGINS and (origin is None or case_origin == origin)
                and os.path.isfile(os.path.join(path, case_management.CASE_INFO_FILE))):
            names.append((stamp, name))
    items = []
    for _, name in sorted(names, reverse=True)[:limit]:
        try:
            info = read_case_info(name)
        except (OSError, ValueError):
            continue
        ids, _, _ = case_x_run_ids(os.path.join(case_management.DATA_PROCESSING, name), info)
        items.append(CaseListItem(case_id=name, origin=info.get("origin"), trigger_type=trigger_type_of(info),
                                  x_run_ids=ids, created_at_utc=iso_z(info.get("created_at"))))
    return items


def find_cases_by_run(x_run_id: str) -> List[str]:
    """Every case whose x_run_ids contain ``x_run_id``, newest first."""
    return [c.case_id for c in list_cases(limit=100000) if x_run_id in c.x_run_ids]

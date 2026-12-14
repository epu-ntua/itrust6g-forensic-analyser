"""
RabbitMQ entry points for new cases: each message on a case queue starts a new
forensic case. There is one channel (QueueChannel, in CHANNELS) per queue:

    doa   queue doa_fa                             origin "doa",  source "use-case-1-v1"
          the message carries STIX; its objects are written to
          {case}/stix/doa_fa_{run_id}.json (the test set's stix/ is skipped)
    aite  queue aite.forensics_analyser.response   origin "aite", source "aite"
          the message is saved as it is to {case}/aite/{queue}_{run_id}.json
          (.txt if it is not JSON); the case gets the whole test set

Per message, in order:
  1. parse the message; one the channel cannot use (doa: invalid JSON or no STIX
     objects, aite: empty) is logged and acked without creating a case
  2. create_case(origin, ...)        dashboard, folder, case_info.json with "trigger"
  3. acquire_case_data(...)          the source's plan (utils_case_acquisition): SIEM
                                     data + the test set <PREFIX>_DATA_FOLDER + the
                                     message, recorded in downloaded_data and "trigger"
  4. run_case_pipeline(...)          only if step 3 succeeded; a failed acquisition is
                                     recorded in pipeline_status and the run stops there
Once the case exists the message is always acked, so a failure in steps 3-4 can
never create a second case on redelivery. Only a failure before that (step 2)
re-queues the message.

One pipeline at a time per channel: once the case is acquired, the consumer stops
consuming, acks the message and runs the pipeline (consume() follow-up); when it
has finished (done, failed or crashed) the consumer connects again and takes the
next message. Messages that arrive meanwhile wait in the broker queue, and none is
left unacked during the run. The doa and aite channels do not wait for each other,
and API starts (/func/trigger_case) are not limited.

Messages already waiting when the consumer starts: the first time it connects,
it acks all of them without creating cases except the newest, which creates a
case; every message after that is processed normally.

Environment (doa: RABBITMQ_CASE_*, aite: RABBITMQ_AITE_*):
    <PREFIX>_CONSUMER     start the consumer at app startup (default false)
    <PREFIX>_QUEUE        queue to consume (default doa_fa / aite.forensics_analyser.response)
    <PREFIX>_DPI_ATTACKS  DPI analyzers, comma-separated (default: pipeline default)
    <PREFIX>_DATA_FOLDER  test data set copied into each case, a folder in
                          DataUnprocessed/wp4_grafana_data (default: TEST_DATA_FOLDER)
    <PREFIX>_DECLARE      declare (create) the queue before consuming (default doa true,
                          aite false: that queue exists and was declared by its owner;
                          a declare with other arguments would be refused)
    RABBITMQ_RULES_QUEUE  queue the finished rules are sent to (default fa-rules)
Broker connection settings are read by rabbitmq.py (RABBITMQ_HOST, ...).

Outgoing: at the end of the pipeline every case saves each Sigma rule recorded in
case_info.json "sigmagen_output" as its own file in output/rules/; cases whose
origin is in RULES_PUBLISH_ORIGINS also send each one to the rules queue, one
rule per message, and push it to the Sigma Rules API (sigma_rules_api: the FA's
local repository there; see publish_case_rules).
"""

import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from utils.utils_communication.rabbitmq import (
    consume, get_queue_status, peek_message, publish_message, sample_messages,
)
from utils.utils_communication import sigma_rules_api
from utils.utils_communication.stix_run_ids import extract_x_run_ids, rule_run_headers
from utils.utils_general.case_creation import acquire_case_data, create_case
from utils.utils_general.case_management import (
    CASE_ORIGINS, DATA_PROCESSING, SOURCE_AITE, SOURCE_USE_CASE_1_V1, case_rel_path, get_case_dir,
    read_case_info, record_case_output, resolve_inputs,
)
from utils.utils_general.case_pipeline import resolve_dpi_attacks, run_case_pipeline

logger = logging.getLogger(__name__)


def _env_flag(name: str, default: str) -> bool:
    return os.getenv(name, default).lower() in ("true", "1", "yes")


# What a channel's messages carry, i.e. how a message becomes case data.
MESSAGE_STIX = "stix"   # STIX objects, written as a bundle to stix/
MESSAGE_RAW = "raw"     # anything, saved as it is

# The last message each consumer received (raw body + inspection + outcome) is kept
# on the DataProcessing volume so it survives restarts. Read by
# GET /testing/rabbitmq/last-received. Not a case folder (no Case_ prefix).
_LAST_MESSAGE_DIR = os.path.join(DATA_PROCESSING, "_rabbitmq")


def _new_state() -> dict:
    """In-process consumer counters for GET /testing/rabbitmq/status."""
    return {
        "started_at": None,
        "connect_attempts": 0,
        "last_connect_error": None,
        "last_connect_error_at": None,
        "messages_received": 0,
        "messages_dropped": 0,
        "cases_created": 0,
        "last_message_at": None,
        "last_drop_reason": None,
        "last_case": None,
        # Messages already waiting at the first connect, and how many of them were
        # acked without a case (all but the newest).
        "waiting_at_start": None,
        "waiting_skipped": 0,
        # The case whose pipeline is running (consuming paused meanwhile), and how
        # many pipelines the consumer has run.
        "pipeline_running": None,
        "pipeline_started_at": None,
        "pipelines_finished": 0,
        "last_pipeline_outcome": None,
    }


@dataclass
class QueueChannel:
    """One case queue: where its messages come from and what case each one starts."""
    name: str                  # "doa" / "aite": logs, status, the endpoints' channel parameter
    enabled: bool
    queue: str
    origin: str                # origin of every case it starts (Case_{origin}_{timestamp})
    source: str                # its acquisition plan (utils_case_acquisition/plans.py)
    data_folder: Optional[str]
    dpi_attacks: str
    declare: bool
    message_kind: str          # MESSAGE_STIX / MESSAGE_RAW
    env_prefix: str            # for messages naming the setting, e.g. RABBITMQ_CASE
    last_message_file: str
    state: dict = field(default_factory=_new_state)
    lock: threading.Lock = field(default_factory=threading.Lock)
    thread: Optional[threading.Thread] = None
    # Waiting messages still to ack without a case; None until the first connect.
    skip_remaining: Optional[int] = None


def _channel_from_env(name: str, prefix: str, default_queue: str, origin: str, source: str,
                      message_kind: str, default_declare: str, last_message_file: str) -> QueueChannel:
    return QueueChannel(
        name=name,
        enabled=_env_flag(f"{prefix}_CONSUMER", "false"),
        # "or": an empty value (e.g. an unset CI variable in the k8s secret) means the default
        queue=os.getenv(f"{prefix}_QUEUE") or default_queue,
        origin=origin,
        source=source,
        # Test data set of every case; empty: TEST_DATA_FOLDER
        data_folder=os.getenv(f"{prefix}_DATA_FOLDER", "") or None,
        dpi_attacks=os.getenv(f"{prefix}_DPI_ATTACKS", ""),
        declare=_env_flag(f"{prefix}_DECLARE", default_declare),
        message_kind=message_kind,
        env_prefix=prefix,
        last_message_file=os.path.join(_LAST_MESSAGE_DIR, last_message_file),
    )


CHANNELS: Dict[str, QueueChannel] = {
    "doa": _channel_from_env("doa", "RABBITMQ_CASE", "doa_fa", "doa", SOURCE_USE_CASE_1_V1,
                             MESSAGE_STIX, "true", "last_message.json"),
    "aite": _channel_from_env("aite", "RABBITMQ_AITE", "aite.forensics_analyser.response",
                              "aite", SOURCE_AITE, MESSAGE_RAW, "false", "last_message_aite.json"),
}

# The doa channel under its earlier names (app startup, publish_case_request).
DOA = CHANNELS["doa"]
CASE_CONSUMER_ENABLED = DOA.enabled
CASE_QUEUE = DOA.queue
LAST_MESSAGE_FILE = DOA.last_message_file

# Outgoing rules (end of the pipeline).
RULES_QUEUE = os.getenv("RABBITMQ_RULES_QUEUE") or "fa-rules"
# Case origins whose rules are sent to RULES_QUEUE when their pipeline ends
# (every case saves its rules to output/rules/): every origin. Narrow this tuple
# to stop some origins' cases from sending.
RULES_PUBLISH_ORIGINS = CASE_ORIGINS

# Seconds to wait before reconnecting a consumer whose connection dropped
RECONNECT_DELAY_SECONDS = 5


def get_channel(name: Optional[str] = None) -> QueueChannel:
    """The channel called ``name`` (default doa); ValueError for an unknown one."""
    name = name or "doa"
    if name not in CHANNELS:
        raise ValueError(f"Unknown channel '{name}'. Valid options: {tuple(CHANNELS)}")
    return CHANNELS[name]


def _update_state(ch: QueueChannel, **changes) -> None:
    """Set state fields; a key starting with "+" adds to a counter instead."""
    with ch.lock:
        for key, value in changes.items():
            if key.startswith("+"):
                ch.state[key[1:]] += value
            else:
                ch.state[key] = value


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def extract_stix_objects(payload: Any) -> List[dict]:
    """
    Return the STIX objects in a bundle, an {"objects": [...]} wrapper or a bare
    list. Keeps dicts with a type and id.
    """
    if isinstance(payload, dict):
        payload = payload.get("objects")
    if not isinstance(payload, list):
        return []
    return [o for o in payload if isinstance(o, dict) and o.get("type") and o.get("id")]


# Body fields that name a raw (aite) message when it has no x_run_id, in order of preference.
RAW_RUN_ID_FIELDS = ("run_id", "id", "message_id")


def _message_id(properties) -> Optional[str]:
    value = getattr(properties, "message_id", None) if properties is not None else None
    return str(value) if value else None


def _run_id(x_run_ids: List[str], payload: Any, body: bytes, properties, fields=()) -> str:
    """
    The message's key, used to name the files it is saved to and in logs: its first
    x_run_id, else the first of ``fields`` in the body, else the AMQP message_id,
    else a body hash. Only a key: the run identifier of a case is its x_run_ids
    (trigger["x_run_ids"]), which stay empty when the message carries none.
    """
    if x_run_ids:
        return x_run_ids[0]
    if isinstance(payload, dict):
        for name in fields:
            if payload.get(name):
                return str(payload[name])
    return _message_id(properties) or hashlib.sha256(body).hexdigest()[:16]


def inspect_message(body: bytes, properties=None) -> dict:
    """
    Dry run of the doa consumer's parsing: what it would make of this message.

    Used by the consumer itself, by GET /testing/rabbitmq/peek and in the saved
    last message, so all three report exactly what the consumer decides.
    ``accepted`` is True when the message would create a case.
    """
    info = {
        "size_bytes": len(body),
        "valid_json": False,
        "shape": None,
        "run_id": None,
        "x_run_ids": [],
        "x_run_id_source": [],
        "message_id": _message_id(properties),
        "bundle_id": None,
        "report_ids": [],
        "object_count": 0,
        "objects_ignored": 0,
        "types": {},
        "accepted": False,
        "reason": None,
    }
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        info["reason"] = f"not valid JSON: {e}"
        return info
    info["valid_json"] = True

    if isinstance(payload, list):
        info["shape"] = "list"
        candidates = payload
    elif isinstance(payload, dict):
        info["shape"] = "bundle" if payload.get("type") == "bundle" else "object"
        candidates = payload.get("objects") if isinstance(payload.get("objects"), list) else []
    else:
        info["shape"] = type(payload).__name__
        candidates = []

    objects = extract_stix_objects(payload)
    info.update(extract_x_run_ids(payload))
    info["run_id"] = _run_id(info["x_run_ids"], payload, body, properties)
    info["report_ids"] = [o["id"] for o in objects if o["type"] == "report"]
    # The sender's bundle id: the case saves the objects in a bundle of its own, so
    # this is the only record of which bundle the case was opened for.
    if isinstance(payload, dict) and payload.get("id"):
        info["bundle_id"] = str(payload["id"])
    info["object_count"] = len(objects)
    info["objects_ignored"] = len(candidates) - len(objects)
    for obj in objects:
        info["types"][obj["type"]] = info["types"].get(obj["type"], 0) + 1

    if not objects:
        info["reason"] = "no STIX objects with a type and an id"
        return info
    info["accepted"] = True
    return info


def inspect_raw_message(body: bytes, properties=None) -> dict:
    """Dry run of the aite consumer's parsing: any non-empty message creates a case."""
    try:
        payload = json.loads(body)
        valid_json = True
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload, valid_json = None, False
    run_ids = extract_x_run_ids(payload)
    info = {
        "size_bytes": len(body),
        "valid_json": valid_json,
        "shape": type(payload).__name__ if valid_json else "text",
        "keys": sorted(payload)[:50] if isinstance(payload, dict) else None,
        "run_id": _run_id(run_ids["x_run_ids"], payload, body, properties, RAW_RUN_ID_FIELDS),
        **run_ids,
        "message_id": _message_id(properties),
        "accepted": bool(body.strip()),
        "reason": None,
    }
    if not info["accepted"]:
        info["reason"] = "an empty body"
    return info


def _inspect(ch: QueueChannel, body: bytes, properties=None) -> dict:
    if ch.message_kind == MESSAGE_STIX:
        return inspect_message(body, properties)
    return inspect_raw_message(body, properties)


def _decoded_body(body: bytes) -> Any:
    """The body as JSON when it parses, else as text (for showing it in the API)."""
    try:
        return json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return body.decode("utf-8", errors="replace")


def _save_last_message(ch: QueueChannel, record: dict) -> None:
    """Write the last received message to the channel's file; never raises."""
    try:
        os.makedirs(os.path.dirname(ch.last_message_file), exist_ok=True)
        tmp = ch.last_message_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(record, f, indent=2)
        os.replace(tmp, ch.last_message_file)
    except Exception:
        logger.exception("[Case Queue %s] Could not save the last message", ch.name)


def _skip_waiting(ch: QueueChannel) -> bool:
    """
    True if this message is one of the messages that were waiting at the first
    connect, other than the newest: it is acked without creating a case.
    """
    with ch.lock:
        if not ch.skip_remaining:
            ch.skip_remaining = 0  # a message arrived: we are past the first connect
            return False
        ch.skip_remaining -= 1
        ch.state["waiting_skipped"] += 1
        done = ch.skip_remaining == 0
        skipped = ch.state["waiting_skipped"]
    if done or skipped % 100 == 0:
        logger.info("[Case Queue %s] Skipped %d waiting message(s)%s", ch.name, skipped,
                    "; the next one creates a case" if done else "")
    return True


def handle_case_message(ch: QueueChannel, body, method, properties, connection,
                        channel) -> Optional[Callable[[], None]]:
    """
    consume() handler: create a case from one queue message (see module docstring).

    Returns normally (ack) for skipped and invalid messages and for everything after
    the case is created; raises (nack + re-queue) only if the case itself cannot be
    created. Once the case is acquired it returns the case's pipeline as a follow-up:
    consume() then pauses consuming, acks and runs it. Every message that is not
    skipped is saved to the channel's last-message file together with its outcome.
    """
    if _skip_waiting(ch):
        return

    tag = f"[Case Queue {ch.name}]"
    info = _inspect(ch, body, properties)
    record = {"received_at": _now(), "queue": ch.queue, "inspection": info,
              "outcome": "processing", "case_name": None, "body": _decoded_body(body)}
    _save_last_message(ch, record)
    _update_state(ch, **{"+messages_received": 1, "last_message_at": record["received_at"]})

    def _finish(outcome: str, case_name: Optional[str] = None) -> None:
        record.update(outcome=outcome, case_name=case_name, finished_at=_now())
        _save_last_message(ch, record)

    def _drop(reason: str) -> None:
        logger.error("%s %s, dropped", tag, reason)
        _update_state(ch, **{"+messages_dropped": 1, "last_drop_reason": reason})
        _finish(f"dropped: {reason}")

    if not info["accepted"]:
        _drop(f"Message has {info['reason']}" if info["valid_json"] else f"Message is {info['reason']}")
        return

    try:
        attack_types = resolve_dpi_attacks([ch.dpi_attacks])
    except ValueError as e:
        _drop(f"{ch.env_prefix}_DPI_ATTACKS: {e}")
        return

    run_id = info["run_id"]
    # run_id only names the case's files; x_run_ids (possibly empty) is the run identifier.
    trigger = {"type": "rabbitmq", "queue": ch.queue, "run_id": run_id,
               "received_at": record["received_at"], "message_id": info["message_id"],
               "x_run_ids": info["x_run_ids"], "x_run_id_source": info["x_run_id_source"]}
    if not info["x_run_ids"]:
        logger.warning("%s Message %s carries no x_run_id (bundle or objects)", tag, run_id)
    if ch.message_kind == MESSAGE_STIX:
        trigger["bundle_id"] = info["bundle_id"]
        trigger["report_ids"] = info["report_ids"]
        message = {"message_objects": extract_stix_objects(json.loads(body))}
        logger.info("%s Run %s: %d STIX object(s) → new %s case (source %s)", tag,
                    run_id, len(message["message_objects"]), ch.origin, ch.source)
    else:
        message = {"message_body": body}
        logger.info("%s Run %s: %d byte message → new %s case (source %s)", tag,
                    run_id, len(body), ch.origin, ch.source)

    # Raises → nack/re-queue; no case exists yet, so a retry cannot duplicate one.
    try:
        case = create_case(ch.origin, ch.source, trigger=trigger)
    except Exception as e:
        _finish(f"re-queued: case creation failed: {e}")
        raise
    case_name = case["case_name"]
    _update_state(ch, **{"+cases_created": 1, "last_case": case_name})

    # From here on the message is always acked.
    try:
        # Records pipeline_status["acquisition"]; raises if any part of it failed.
        acquire_case_data(ch.origin, ch.source, case["case_timestamp"],
                          local_data_folder=ch.data_folder, run_id=run_id,
                          message_queue=ch.queue, **message)
    except Exception as e:
        logger.exception("%s Data acquisition failed for %s, pipeline not started", tag, case_name)
        _finish(f"case created, acquisition failed (pipeline not started): {e}", case_name)
        return

    _finish("case created, pipeline running", case_name)
    return lambda: _run_pipeline(ch, case["case_timestamp"], case_name, attack_types, _finish)


def _run_pipeline(ch: QueueChannel, timestamp: str, case_name: str, attack_types: List[str],
                  finish: Callable[[str, Optional[str]], None]) -> None:
    """A message's pipeline, run while the channel's consumer is paused; never raises."""
    tag = f"[Case Queue {ch.name}]"
    logger.info("%s Case %s created, pipeline running; consuming paused (DPI: %s)",
                tag, case_name, attack_types)
    _update_state(ch, pipeline_running=case_name, pipeline_started_at=_now())
    try:
        result = run_case_pipeline(ch.origin, timestamp, attack_types)
        failed = result["failed_stages"]
        outcome = (f"case created, pipeline failed (stages: {', '.join(failed)})" if failed
                   else "case created, pipeline done")
    except Exception as e:
        logger.exception("%s Pipeline crashed for %s", tag, case_name)
        outcome = f"case created, pipeline crashed: {e}"
    finish(outcome, case_name)
    _update_state(ch, **{"pipeline_running": None, "+pipelines_finished": 1,
                         "last_pipeline_outcome": f"{case_name}: {outcome}"})
    logger.info("%s %s: %s; consuming again", tag, case_name, outcome)


def _count_waiting(ch: QueueChannel) -> None:
    """
    At the first connect: note how many messages are waiting, so all but the
    newest are skipped. Not repeated on reconnects. Leaves skip_remaining None
    (try again next connect) if the queue cannot be inspected.
    """
    if ch.skip_remaining is not None:
        return
    status = get_queue_status(ch.queue)
    if status is None:
        return
    waiting = status["message_count"]
    with ch.lock:
        if ch.skip_remaining is not None:
            return
        ch.skip_remaining = max(waiting - 1, 0)
        ch.state["waiting_at_start"] = waiting
    if waiting > 1:
        logger.warning("[Case Queue %s] %d message(s) waiting on '%s': acking the %d oldest "
                       "without creating cases; the newest creates a case",
                       ch.name, waiting, ch.queue, waiting - 1)


def _consume_forever(ch: QueueChannel) -> None:
    """Blocking consumer that reconnects whenever the connection drops."""
    tag = f"[Case Queue {ch.name}]"
    while True:
        try:
            logger.info("%s Starting RabbitMQ consumer for queue '%s'", tag, ch.queue)
            _update_state(ch, **{"+connect_attempts": 1})
            _count_waiting(ch)
            if consume(ch.queue, lambda *args: handle_case_message(ch, *args),
                       prefetch=1, declare=ch.declare):
                continue   # paused for a pipeline that has now finished: take the next message
            logger.warning("%s Consumer for '%s' stopped — reconnecting", tag, ch.queue)
        except Exception as e:
            logger.error("%s Consumer for '%s' failed: %r — retrying in %ss",
                         tag, ch.queue, e, RECONNECT_DELAY_SECONDS)
            _update_state(ch, last_connect_error=repr(e), last_connect_error_at=_now())
        time.sleep(RECONNECT_DELAY_SECONDS)


def start_case_consumer(ch: Optional[QueueChannel] = None) -> threading.Thread:
    """
    Start a channel's consumer (default doa) in a daemon thread. Returns
    immediately and never blocks startup, even when the broker is unreachable.
    """
    ch = ch or DOA
    thread = threading.Thread(
        target=_consume_forever, args=(ch,), daemon=True,
        name=f"rmq-consumer-{ch.queue}",
    )
    thread.start()
    ch.thread = thread
    _update_state(ch, started_at=_now())
    return thread


# ---------------------------------------------------------------------------
# Outgoing rules (fa-rules)
# ---------------------------------------------------------------------------

def publish_rule(rule_yaml: str, headers: Optional[dict] = None) -> str:
    """
    Send one Sigma rule to RULES_QUEUE: the body is the rule's YAML text
    (content_type application/yaml); ``headers`` carry where it came from.
    Returns the AMQP message_id it was sent with (a new uuid per message).
    """
    message_id = str(uuid.uuid4())
    publish_message(
        RULES_QUEUE,
        rule_yaml,
        properties={"content_type": "application/yaml", "headers": headers or {},
                    "message_id": message_id, "timestamp": int(time.time())},
    )
    return message_id


_RULE_ID = re.compile(r"^id:\s*['\"]?([^'\"\s]+)", re.MULTILINE)


def sigma_rule_id(rule_yaml: str) -> Optional[str]:
    """The top-level ``id`` of a Sigma rule's YAML (set by SigmaGen's header step), or None."""
    m = _RULE_ID.search(rule_yaml or "")
    return m.group(1) if m else None


# =============================================================================
# STAGE INPUTS (publish_rules): read from case_info.json via resolve_inputs()
# =============================================================================
RULES_INPUTS = (
    ("sigmagen_output", None),   # SigmaGen results: lists of entries with rules[].yaml
)
# Where each rule is saved, one .yml per rule (relative to the case folder).
RULES_FOLDER = "output/rules"
# Where SigmaGen writes its results: correlator rules directly in it, the other
# sources in a subfolder each (frigate_llm/, frigate_template/).
SIGMA_FOLDER = "output/sigma"


def _rule_source(sigma_rel_path: str) -> str:
    """The rule source of a SigmaGen file: its subfolder of output/sigma/, or "dpi" for the
    correlator rules written directly in it."""
    sub = os.path.dirname(os.path.relpath(sigma_rel_path.replace("\\", "/"), SIGMA_FOLDER))
    return sub.replace("\\", "/") if sub and not sub.startswith("..") else "dpi"


def _rule_file_name(sigma_rel_path: str, number: int) -> str:
    """
    output/rules/ name of a rule: its SigmaGen file's stem plus a running number,
    in the same subfolder as the SigmaGen file under output/sigma/ (correlator rules
    directly in output/rules/).
    """
    stem = os.path.basename(sigma_rel_path)
    stem = stem[:-len("_sigma.json")] if stem.endswith("_sigma.json") else os.path.splitext(stem)[0]
    source = _rule_source(sigma_rel_path)
    name = f"{stem}__rule{number:02d}.yml"
    return name if source == "dpi" else f"{source}/{name}"


def publish_case_rules(origin: str, selection: str = "latest",
                       timestamp: Optional[str] = None, send: Optional[bool] = None) -> dict:
    """
    Save every valid Sigma rule of the case's SigmaGen results (RULES_INPUTS: every
    source, i.e. output/sigma/ and its subfolders) as its own YAML file in
    {case}/output/rules/ (the same subfolder as its SigmaGen file) and, for cases whose origin is in
    RULES_PUBLISH_ORIGINS, send each one to RULES_QUEUE (one rule per message,
    the saved file's contents). ``send`` overrides the origin check. Runs as the
    last pipeline step for every case.

    Rules SigmaGen marked invalid (``valid`` false, schema check) are neither
    saved here nor sent; the SigmaGen runner keeps them in output/rules_invalid/.
    Entries that SigmaGen marked ``duplicate_of`` another indicator repeat that
    indicator's rules, so they are neither saved nor sent again.

    Each rule sent to the queue is also pushed to the Sigma Rules API
    (sigma_rules_api.push_rule), recorded per rule under "sigma_api"; an API
    failure is recorded, never raised.

    Each rule file is recorded under "publish_rules_output" (keyed by the .yml
    path, with the SigmaGen file it came from as "inputs" and whether it was
    sent). Returns a summary whose ``files_processed`` lists only the SigmaGen
    files that had rules.
    """
    if send is None:
        send = origin in RULES_PUBLISH_ORIGINS
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)
    # The x_run_ids of the message that opened the case (none for API-started cases,
    # and none is never replaced by something else: see stix_run_ids).
    x_run_ids = case_data["trigger"].get("x_run_ids") or []
    rules_dir = os.path.join(case_dir, RULES_FOLDER)

    processed = []
    total = 0
    api_counts = {"pushed": 0, "failed": 0}
    for path in resolve_inputs(case_dir, case_data, RULES_INPUTS):
        rel_path = case_rel_path(case_dir, path)
        with open(path) as f:
            entries = json.load(f)
        saved = 0
        for entry in entries:
            if entry.get("duplicate_of"):
                continue
            for rule in entry.get("rules", []):
                if not rule.get("valid"):
                    continue
                saved += 1
                rule_path = os.path.join(rules_dir, _rule_file_name(rel_path, saved))
                os.makedirs(os.path.dirname(rule_path), exist_ok=True)
                with open(rule_path, "w", encoding="utf-8") as f:
                    f.write(rule["yaml"])
                rel_rule = case_rel_path(case_dir, rule_path)
                rule_id = sigma_rule_id(rule["yaml"])

                message_id = published_at = api_result = None
                if send:
                    message_id = publish_rule(rule["yaml"], headers={
                        "x_case_name": case_name,
                        **rule_run_headers(x_run_ids),
                        "x_sigma_rule_id": rule_id,
                        "x_indicator_id": entry.get("indicator_id"),
                        "x_rule_title": rule.get("title"),
                        "x_source_file": rel_path,
                        "x_rule_source": _rule_source(rel_path),
                        "x_rule_file": rel_rule,
                    })
                    published_at = _now()
                    api_result = _push_to_sigma_api(rule["yaml"], rule_id, rel_rule)
                    api_counts["pushed" if api_result["pushed"] else "failed"] += 1
                record_case_output(case_name, "publish_rules_output", rel_rule, {
                    "inputs": [rel_path],
                    "indicator_id": entry.get("indicator_id"),
                    "rule_source": _rule_source(rel_path),
                    "rule_title": rule.get("title"),
                    "sigma_rule_id": rule_id,
                    "queue": RULES_QUEUE if send else None,
                    "sent": send,
                    "published_at": published_at,
                    "amqp_message_id": message_id,
                    "x_run_ids": x_run_ids,
                    "sigma_api": api_result,
                })
        if saved:
            processed.append({"input": rel_path, "rules": saved})
            total += saved

    logger.info("[Rules] Saved %d rule(s) of case %s to %s%s", total, case_name, RULES_FOLDER,
                (f" and sent them to '{RULES_QUEUE}'; Sigma Rules API: {api_counts['pushed']} pushed, "
                 f"{api_counts['failed']} failed") if send else " (not sent)")
    return {"case_name": case_name, "queue": RULES_QUEUE if send else None, "sent": send,
            "files_processed": processed, "rules": total,
            "api_pushed": api_counts["pushed"], "api_failed": api_counts["failed"]}


def _push_to_sigma_api(rule_yaml: str, rule_id: Optional[str], rel_rule: str) -> dict:
    """Push one rule to the Sigma Rules API; the outcome, never an exception."""
    result = {"pushed": False, "action": None, "repo_id": None, "pushed_at": None, "error": None}
    if not sigma_rules_api.sigma_api_configured():
        result["error"] = "SIGMA_API_URL / SIGMA_API_TOKEN not set"
    elif not rule_id:
        result["error"] = "rule has no id"
    else:
        try:
            pushed = sigma_rules_api.push_rule(rule_yaml, rule_id)
            result.update(pushed=True, action=pushed["action"], repo_id=pushed["repo_id"],
                          pushed_at=_now())
        except Exception as e:  # recorded, never raised: the pipeline goes on
            logger.warning("[Rules] Sigma Rules API push of %s failed: %s", rel_rule, e)
            result["error"] = f"{type(e).__name__}: {e}"
    return result


# ---------------------------------------------------------------------------
# Debug views (GET /testing/rabbitmq/...): show what a queue holds and what its
# consumer did, without needing access to the cluster or its logs.
# ---------------------------------------------------------------------------

def get_consumer_status(channel: Optional[str] = None) -> dict:
    """A channel's consumer settings and counters, plus the broker's view of its queue."""
    ch = get_channel(channel)
    with ch.lock:
        state = dict(ch.state)
    return {
        "channel": ch.name,
        "queue": ch.queue,
        "consumer_enabled": ch.enabled,
        "consumer_thread_alive": bool(ch.thread and ch.thread.is_alive()),
        "declare": ch.declare,
        "case_origin": ch.origin,
        "case_source": ch.source,
        "case_data_folder": ch.data_folder,
        "case_dpi_attacks": ch.dpi_attacks,
        # None: broker unreachable or queue missing. consumer_count 0 while the
        # consumer is enabled means it is not connected (see last_connect_error),
        # or that it is paused while a pipeline runs (pipeline_running).
        "broker_queue": get_queue_status(ch.queue),
        **state,
    }


def peek_case_queue(queue: Optional[str] = None, include_body: bool = True,
                    channel: Optional[str] = None) -> dict:
    """
    Look at the first message waiting on a channel's queue (or ``queue``) without
    consuming it, and dry-run that channel's parsing on it. Raises on broker errors
    (unreachable, queue missing).
    """
    ch = get_channel(channel)
    queue = queue or ch.queue
    peeked = peek_message(queue)
    result = {"channel": ch.name, "queue": queue, "broker_queue": get_queue_status(queue), "message": None}
    if peeked is None:
        result["note"] = ("Queue is empty. A running consumer takes each message "
                          "immediately; see /testing/rabbitmq/last-received.")
        return result
    body, method, properties = peeked
    message = {
        "redelivered": bool(method.redelivered),
        "properties": {k: v for k, v in {
            "message_id": properties.message_id,
            "content_type": properties.content_type,
            "timestamp": properties.timestamp,
            "headers": properties.headers,
        }.items() if v is not None},
        "inspection": _inspect(ch, body, properties),
    }
    if include_body:
        message["body"] = _decoded_body(body)
    result["message"] = message
    return result


# Object paths a STIX pattern compares, e.g. "process:name" in "[process:name = 'x']".
_PATTERN_PATH = re.compile(r"([a-z0-9-]+:[A-Za-z0-9_.'\-]+)\s*(?:=|!=|<|>|IN|LIKE|MATCHES)")


def _counted(counter: Counter, limit: int = 50) -> dict:
    return dict(counter.most_common(limit))


def survey_queue(count: int = 200, channel: Optional[str] = None, examples: bool = True) -> dict:
    """
    Read up to ``count`` messages of a channel's queue without removing them
    (rabbitmq.sample_messages) and summarise what they hold, for planning how each
    kind of result is turned into Sigma rules. Written for AITE results
    ({status, query, report: STIX bundle as a JSON string, timing}); other bodies are
    counted by their keys. ``examples``: one message per (status, evidence kind),
    with its indicators and the report's other object types.
    """
    ch = get_channel(channel)
    messages = sample_messages(ch.queue, count)
    c = {name: Counter() for name in (
        "body_keys", "status", "query", "report_type", "object_types", "indicators_per_report",
        "kind", "severity", "indicator_types", "kill_chain_phase", "pattern_paths",
        "indicator_name", "host", "risk_level", "extensions", "finding")}
    started = []
    report_errors = []
    picked: dict = {}

    for body, method, properties in messages:
        try:
            payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            c["body_keys"]["<not JSON>"] += 1
            continue
        if not isinstance(payload, dict):
            c["body_keys"][f"<{type(payload).__name__}>"] += 1
            continue
        c["body_keys"][", ".join(sorted(payload))] += 1
        status = str(payload.get("status"))
        c["status"][status] += 1
        c["query"][str(payload.get("query"))] += 1
        timing = payload.get("timing") if isinstance(payload.get("timing"), dict) else {}
        if timing.get("started_at"):
            started.append(timing["started_at"])

        report = payload.get("report")
        c["report_type"][type(report).__name__] += 1
        if isinstance(report, str):
            try:
                report = json.loads(report)
            except json.JSONDecodeError as e:
                report_errors.append({"message_id": properties.message_id, "error": str(e),
                                      "start": report[:200]})
                report = None
        objects = report.get("objects", []) if isinstance(report, dict) else []
        objects = [o for o in objects if isinstance(o, dict)]

        hosts = [o.get("name") for o in objects if o.get("type") == "identity"]
        for host in hosts:
            c["host"][str(host)] += 1
        for o in objects:
            c["object_types"][o.get("type")] += 1
            for ext in (o.get("extensions") or {}):
                c["extensions"][f"{o.get('type')}: {ext}"] += 1
            if o.get("type") == "x-trust-score":
                c["risk_level"][str(o.get("risk_level"))] += 1

        indicators = [o for o in objects if o.get("type") == "indicator"]
        c["indicators_per_report"][len(indicators)] += 1
        kinds = []
        for ind in indicators:
            evidence = (ind.get("extensions") or {}).get("x-aite-evidence-ext") or {}
            kind = str(evidence.get("kind", "<none>"))
            kinds.append(kind)
            c["kind"][kind] += 1
            c["severity"][str(evidence.get("severity"))] += 1
            for t in ind.get("indicator_types") or []:
                c["indicator_types"][t] += 1
            for phase in ind.get("kill_chain_phases") or []:
                c["kill_chain_phase"][f"{phase.get('kill_chain_name')}: {phase.get('phase_name')}"] += 1
            for path in set(_PATTERN_PATH.findall(ind.get("pattern", ""))):
                c["pattern_paths"][path] += 1
            c["indicator_name"][str(ind.get("name"))] += 1
            # The same finding on the same host: what a dedup would key on.
            c["finding"][f"{'/'.join(map(str, hosts))} | {kind} | {ind.get('name')}"] += 1

        if examples:
            for kind in kinds or ["<no indicator>"]:
                key = f"{status} | {kind}"
                if key in picked:
                    continue
                picked[key] = {
                    "message_id": properties.message_id,
                    "query": payload.get("query"),
                    "timing": timing,
                    "object_types": sorted({o.get("type") for o in objects}),
                    "indicators": [i for i in indicators
                                   if ((i.get("extensions") or {}).get("x-aite-evidence-ext") or {})
                                   .get("kind", "<none>") == kind] or None,
                    "non_report_fields": {k: v for k, v in payload.items() if k != "report"},
                }

    return {
        "channel": ch.name,
        "queue": ch.queue,
        "broker_queue": get_queue_status(ch.queue),
        "sampled": len(messages),
        "note": "Messages read from the head of the queue (the oldest) and put back, "
                "marked redelivered; none was removed.",
        "time_range": {"first_started_at": min(started) if started else None,
                       "last_started_at": max(started) if started else None},
        "distinct_findings": len(c["finding"]),
        **{name: _counted(counter) for name, counter in c.items()},
        "report_parse_errors": report_errors[:10],
        "examples": picked if examples else None,
    }


def read_last_message(include_body: bool = True, channel: Optional[str] = None) -> Optional[dict]:
    """The last message a channel's consumer received, or None if it has received none."""
    path = get_channel(channel).last_message_file
    if not os.path.exists(path):
        return None
    with open(path) as f:
        record = json.load(f)
    if not include_body:
        record.pop("body", None)
    return record


def publish_case_request(stix: Any, run_id: Optional[str] = None) -> None:
    """
    Publish STIX to the doa case queue the way the SIEM side does (mainly for testing):
    a bundle, or a list of objects wrapped into one, with ``run_id`` as x_run_id.
    """
    if isinstance(stix, list):
        stix = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": stix}
    if run_id:
        stix = {**stix, "x_run_id": run_id}
    publish_message(CASE_QUEUE, stix, compact=True, log_note=f"x_run_id={run_id}")

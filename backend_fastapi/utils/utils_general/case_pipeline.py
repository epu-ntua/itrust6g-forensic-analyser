"""
Sequential processing pipeline for a forensic case.

Runs every analysis stage over one case, in order, by calling the same
``run_*_for_case`` runners the per-stage /data-proc/ endpoints use:

  1. benign_filter   run_benign_filter_for_case     -> output/benign/
  2. dpi             run_dpi_per_attack (selected)   -> output/dpi/
  3. correlator      run_correlator_for_case        -> output/correlator/
                     (one run per EVE × DPI output)
  4. sigmagen        run_sigmagen_for_case          -> output/sigma/
                     (SigmaGen service reads the correlator outputs and writes the rules;
                     repeated while no rule is valid, invalid ones kept in output/rules_invalid/)
  5. publish_rules   publish_case_rules             -> output/rules/ (one .yml per valid rule)
                     and RabbitMQ queue fa-rules + the Sigma Rules API (sending only
                     for origins in rabbitmq_communication.RULES_PUBLISH_ORIGINS);
                     skipped when sigmagen failed
  6. stix_builder    run_stix_builder_for_case      -> output/stix/case_bundle.json
                     (Frigate log objects + SCO classifier + merge with the correlator
                     STIX into one bundle; step states in pipeline_status "steps")
  7. publish_cti     publish_case_cti               -> output/cti/ and OpenCTI (that bundle)

Every stage finds its input files in case_info.json (each runner declares them
in an INPUTS block at the top of its module) and records its outputs there.

The pipeline only runs on a case whose data acquisition succeeded
(pipeline_status["acquisition"] done). It starts by resetting the case
(reset_case_outputs: output/ deleted, output sections emptied, statuses pending),
so running it again on an existing case is a clean rerun.

Each runner returns only once its outputs are written, so no file watching is
needed. A stage that raises, or that finds no input to process, is recorded as
failed and the pipeline moves on: the correlator falls back to the downloaded
EVE when there is no benign-filter output, and the SCO classifier works on
whatever STIX it finds. SigmaGen runs after the other analysis stages because it
is by far the slowest (local LLM, minutes per indicator) and only depends on the
correlator output; publish_rules then saves (and, for some origins, sends) its rules.
The STIX Builder runs at the end, when every output exists, and publish_cti sends its
one bundle to OpenCTI (a CTI failure is recorded in "publish_cti_output", not a
failed stage).

Stages run one after another (not in parallel) because they all update the same
case_info.json through record_case_output.

Progress is kept in case_info.json under "pipeline_status", one key per stage
plus "acquisition" and "overall" (all pre-created as pending), each with a
"state" of pending / running / done / failed (publish_rules: also skipped) and,
once finished, a "duration_seconds" (the "overall" one is the pipeline's total
time) and an "error" when something failed. Per-file results live in the stages' *_output
sections, not here.

The DPI analyzers to run are chosen per run with ``dpi_attacks`` (names from
ANALYZERS, or "all"); when none are given only DEFAULT_DPI_ATTACKS run.

Entry points
------------
    run_case_pipeline(origin, timestamp, dpi_attacks=None)            blocking
    start_case_pipeline_thread(origin, timestamp, dpi_attacks=None)   background daemon thread
"""

import logging
import threading
import time
from typing import Callable, Iterable, List, Optional

from utils.utils_benign_filter.benign_filter_management import run_benign_filter_for_case
from utils.utils_correlator.run_correlator_for_case import run_correlator_for_case
from utils.utils_dpi.run_dpi_per_attack import ANALYZERS, run_dpi_per_attack
from utils.utils_general.case_management import (
    read_case_info, record_case_output, reset_case_outputs,
)
from utils.utils_sigmagen.run_sigmagen_for_case import run_sigmagen_for_case
from utils.utils_stix_builder.run_stix_builder_for_case import run_stix_builder_for_case

log = logging.getLogger(__name__)

STAGES = ("benign_filter", "dpi", "correlator", "sigmagen", "publish_rules", "stix_builder",
          "publish_cti")
_STATUS_SECTION = "pipeline_status"

# DPI analyzers run when the caller does not choose any
DEFAULT_DPI_ATTACKS = ("bruteforce",)


def _set_status(case_name: str, key: str, state: str, **extra) -> None:
    record_case_output(case_name, _STATUS_SECTION, key, {"state": state, **extra})


def _run_stage(case_name: str, stage: str, fn: Callable[[], dict]) -> dict:
    """Run one stage, recording its status and duration. Never raises."""
    log.info("[Pipeline][%s] %s: starting", case_name, stage)
    _set_status(case_name, stage, "running")
    start = time.perf_counter()
    try:
        summary = fn()
    except Exception as e:
        duration = round(time.perf_counter() - start, 2)
        log.exception("[Pipeline][%s] %s: failed after %.2fs", case_name, stage, duration)
        _set_status(case_name, stage, "failed", error=str(e), duration_seconds=duration)
        return {"state": "failed", "error": str(e), "duration_seconds": duration}

    duration = round(time.perf_counter() - start, 2)
    log.info("[Pipeline][%s] %s: done in %.2fs", case_name, stage, duration)
    # Partial failures (e.g. one DPI analyzer of several) are kept as the error.
    extra = {"error": str(summary["errors"])} if summary.get("errors") else {}
    if summary.get("steps"):  # stages made of steps (stix_builder): each step's state
        extra["steps"] = summary["steps"]
    _set_status(case_name, stage, "done", duration_seconds=duration, **extra)
    return {"state": "done", "summary": summary, "duration_seconds": duration}


def _require_input(summary: dict, key: str, what: str) -> dict:
    """Fail the stage when the runner processed nothing."""
    if not summary.get(key):
        raise RuntimeError(f"No input: {what}")
    return summary


def resolve_dpi_attacks(attacks: Optional[Iterable[str]]) -> List[str]:
    """
    Turn the caller's DPI selection into a list of ANALYZERS keys.

    Items may be comma-separated ("sqli,rudy"); "all" selects every analyzer;
    nothing selected falls back to DEFAULT_DPI_ATTACKS. Raises ValueError on an
    unknown name.
    """
    names = [n.strip().lower() for item in (attacks or []) for n in str(item).split(",")]
    names = [n for n in names if n]
    if not names:
        return list(DEFAULT_DPI_ATTACKS)
    if "all" in names:
        return list(ANALYZERS)

    unknown = [n for n in names if n not in ANALYZERS]
    if unknown:
        raise ValueError(
            f"Unknown DPI attack type(s) {unknown}. "
            f"Valid options: {sorted(ANALYZERS)} or 'all'"
        )
    return list(dict.fromkeys(names))  # dedupe, keep order


def _run_all_dpi(origin: str, timestamp: str, attack_types: List[str]) -> dict:
    """
    Run the selected DPI analyzers. One analyzer failing does not stop the
    others; the stage fails if every analyzer failed or no pcap was processed.
    """
    results, errors = {}, {}
    pcaps_processed = set()
    for attack_type in attack_types:
        try:
            result = run_dpi_per_attack(attack_type, origin, "specific", timestamp)
            results[attack_type] = result.get("total_events")
            pcaps_processed.update(result.get("pcaps_processed") or [])
        except Exception as e:
            log.exception("[Pipeline] DPI '%s' failed", attack_type)
            errors[attack_type] = str(e)

    if errors and not results:
        raise RuntimeError(f"All DPI analyzers failed: {errors}")
    if not pcaps_processed:
        detail = f" (errors: {errors})" if errors else ""
        raise RuntimeError(f"No input: no pcap processed from downloaded_data[\"pcap\"]{detail}")
    return {"attack_types": attack_types, "events_per_attack": results, "errors": errors}


def run_case_pipeline(origin: str, timestamp: str,
                      dpi_attacks: Optional[Iterable[str]] = None) -> dict:
    """
    Run all stages, in order, over the case Case_{origin}_{timestamp}.

    Every runner is pinned to this case with selection="specific", so a newer
    case created while the pipeline runs cannot be picked up halfway through.
    ``dpi_attacks`` selects the DPI analyzers (see resolve_dpi_attacks).

    Raises RuntimeError, without touching the case, if its data acquisition did
    not succeed. Otherwise resets the case's outputs first (reset_case_outputs).
    """
    case_name = f"Case_{origin}_{timestamp}"
    attack_types = resolve_dpi_attacks(dpi_attacks)

    acquisition = read_case_info(case_name)["pipeline_status"]["acquisition"]
    if acquisition.get("state") != "done":
        raise RuntimeError(
            f"Data acquisition of {case_name} is '{acquisition.get('state')}' "
            f"({acquisition.get('error', 'no error recorded')}); pipeline not started")

    log.info("[Pipeline] Starting for case: %s (DPI: %s)", case_name, attack_types)
    reset_case_outputs(case_name)
    _set_status(case_name, "overall", "running")
    start = time.perf_counter()

    # Imported here: rabbitmq_communication imports this module (to start pipelines).
    from utils.utils_communication.rabbitmq_communication import publish_case_rules
    from utils.utils_communication.opencti import publish_case_cti

    stage_fns = {
        "benign_filter": lambda: _require_input(
            run_benign_filter_for_case(origin, "specific", timestamp), "files_processed",
            "no eve/fast/argus files with usable lines in downloaded_data"),
        "dpi": lambda: _run_all_dpi(origin, timestamp, attack_types),
        "correlator": lambda: _require_input(
            run_correlator_for_case(origin, "specific", timestamp), "files_processed",
            "no EVE file found to correlate"),
        "sigmagen": lambda: _require_input(
            run_sigmagen_for_case(origin, "specific", timestamp), "files_processed",
            "no correlator indicators or Frigate signals to generate Sigma rules for"),
        # Saves the rules for every case; sends them only for RULES_PUBLISH_ORIGINS.
        "publish_rules": lambda: _require_input(
            publish_case_rules(origin, "specific", timestamp), "files_processed",
            "no SigmaGen results with rules to save"),
        # Frigate objects + SCO classifier + merge; skipped steps (no input) are not a
        # failure, the stage fails only when a step failed and none was done.
        "stix_builder": lambda: run_stix_builder_for_case(origin, "specific", timestamp),
        # Every origin; sends nothing without the STIX Builder's bundle, and records a
        # CTI failure (or that there was nothing to send) in publish_cti_output.
        "publish_cti": lambda: publish_case_cti(origin, "specific", timestamp),
    }

    stages = {}
    for stage in STAGES:
        # Nothing to publish when SigmaGen failed (e.g. no valid rule after its retries).
        if stage == "publish_rules" and stages["sigmagen"]["state"] == "failed":
            _set_status(case_name, stage, "skipped", error="sigmagen failed")
            stages[stage] = {"state": "skipped", "error": "sigmagen failed"}
            continue
        stages[stage] = _run_stage(case_name, stage, stage_fns[stage])

    failed = [s for s, r in stages.items() if r["state"] == "failed"]
    total = round(time.perf_counter() - start, 2)
    _set_status(case_name, "overall", "failed" if failed else "done",
                failed_stages=failed, duration_seconds=total)
    log.info("[Pipeline] Finished for case %s in %.2fs (failed stages: %s)",
             case_name, total, failed or "none")

    return {"case_name": case_name, "stages": stages, "failed_stages": failed,
            "duration_seconds": total}


def _run_case_pipeline_safely(origin: str, timestamp: str,
                              dpi_attacks: Optional[Iterable[str]] = None) -> None:
    """Thread target: an unexpected error must not die silently."""
    try:
        run_case_pipeline(origin, timestamp, dpi_attacks)
    except Exception:
        log.exception("[Pipeline] Pipeline crashed for case Case_%s_%s", origin, timestamp)


def start_case_pipeline_thread(origin: str, timestamp: str,
                               dpi_attacks: Optional[Iterable[str]] = None) -> threading.Thread:
    """
    Launch run_case_pipeline for one specific case in a background daemon thread.

    Returns the thread object so callers can join() it if needed, but it is
    safe to ignore — the thread will not block the server.
    """
    thread = threading.Thread(
        target=_run_case_pipeline_safely,
        kwargs=dict(origin=origin, timestamp=timestamp, dpi_attacks=dpi_attacks),
        daemon=True,
        name=f"case-pipeline-Case_{origin}_{timestamp}",
    )
    thread.start()
    log.info("[Pipeline] Background thread started — case: Case_%s_%s", origin, timestamp)
    return thread

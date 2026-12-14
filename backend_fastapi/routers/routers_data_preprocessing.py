import os
from typing import List, Literal, Optional

from fastapi import APIRouter, HTTPException, Query
from utils.utils_dpi.run_dpi_per_attack import run_dpi_per_attack
from utils.utils_benign_filter.benign_filter_management import run_benign_filter_for_case
from utils.utils_correlator.run_correlator_for_case import run_correlator_for_case
from utils.utils_cysecbert.run_sco_classifier_for_case import run_sco_classifier_for_case
from utils.utils_sigmagen.run_sigmagen_for_case import run_sigmagen_for_case
from utils.utils_stix_builder.run_stix_builder_for_case import run_stix_builder_for_case
from utils.utils_general.case_management import get_case_dir, get_case_file, read_case_info
from utils.utils_general.case_pipeline import (
    resolve_dpi_attacks,
    run_case_pipeline,
    start_case_pipeline_thread,
)

router = APIRouter(
    prefix="/data-proc",
)


@router.post("/run_dpi_per_attack", tags=["test_list"])
def run_dpi_per_attack_endpoint(
    attack_type: str = "bruteforce",
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
):
    """
    Run a single DPI analyzer across every pcap in a case's input folder.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``.
    """
    try:
        result = run_dpi_per_attack(attack_type, origin, selection, timestamp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return {
        "status": "success",
        "origin": origin,
        **result,
    }


@router.post("/run_benign_filter", tags=["test_list"])
def run_benign_filter_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
):
    """
    Run the benign/attack filter over all viable files in a case folder.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``.
    """
    try:
        result = run_benign_filter_for_case(origin, selection, timestamp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return {
        "status": "success",
        "origin": origin,
        **result,
    }


@router.post("/run_correlator", tags=["test_list"])
def run_correlator_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
    session_threshold: float = 60.0,
):
    """
    Run the multi-layer forensic correlator over a case's EVE evidence.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``. The correlator prefers the benign-filter's
    attack-only EVE output when present, otherwise falls back to the original
    downloaded EVE file(s). Output STIX bundles are written under the case's
    output/correlator/ folder and recorded in the case JSON.
    """
    try:
        result = run_correlator_for_case(origin, selection, timestamp, session_threshold)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return {
        "status": "success",
        "origin": origin,
        **result,
    }


@router.post("/run_sco_classifier", tags=["test_list"])
def run_sco_classifier_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
    confidence_threshold: float = 0.72,
):
    """
    Run the CySecBERT SCO indicator classifier over every viable file in a case.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``. Every JSON file in the case that contains
    STIX SCOs is classified; the resulting Indicator bundles are written under the
    case's output/sco/ folder and recorded in the case JSON.
    """
    try:
        result = run_sco_classifier_for_case(origin, selection, timestamp, confidence_threshold)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return {
        "status": "success",
        "origin": origin,
        **result,
    }


@router.post("/run_stix_builder", tags=["test_list"])
def run_stix_builder_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
):
    """
    Run the STIX Builder over a case (the pipeline's stix_builder stage on its own):
    STIX objects from the case's Frigate logs, the SCO classifier, and the merge of the
    correlator, SCO and Frigate bundles into output/stix/case_bundle.json (the bundle
    /publish_cti sends). Each step's state (done / skipped / failed) is returned under
    "steps". Fails (502) only when a step failed and none was done.
    """
    try:
        result = run_stix_builder_for_case(origin, selection, timestamp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return {"status": "success", "origin": origin, **result}


@router.post("/publish_cti", tags=["test_list"])
def publish_cti_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
):
    """
    Send the STIX Builder's case bundle to OpenCTI with a report named after the case
    (the pipeline's last step, run on its own). The outcome, a CTI failure included, is
    recorded under "publish_cti_output" and returned.
    """
    from utils.utils_communication.opencti import publish_case_cti
    try:
        result = publish_case_cti(origin, selection, timestamp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"status": "success", "origin": origin, **result}


@router.post("/run_sigmagen", tags=["test_list"])
def run_sigmagen_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
    n_rules: int = Query(default=1, ge=1, le=5),
    prompt_variant: Optional[Literal["full", "v0", "v1", "v2"]] = Query(
        default=None,
        description="SigmaGen prompt: 'full' (RAG prompt over each indicator's description) or "
                    "'v0' (the model's training format over the DPI attack type), "
                    "'v1' (v0 plus the observed network behaviour and port from DPI), "
                    "'v2' (v0 plus the attack's ATT&CK technique). "
                    "Default: SIGMAGEN_PROMPT_VARIANT, else SigmaGen's default.",
    ),
    max_attempts: Optional[int] = Query(
        default=None, ge=1, le=10,
        description="Generation calls in total per LLM source while some indicator / signal "
                    "has no valid rule. Default: SIGMAGEN_MAX_ATTEMPTS (5).",
    ),
):
    """
    Generate Sigma rules for a case's correlator indicators via the SigmaGen service.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``. SigmaGen reads the case's output/correlator/
    bundles from the shared DataProcessing volume and writes the rules to
    output/sigma/; the outputs are recorded in the case JSON. Synchronous: with
    the local model this can take many minutes.

    Runs only this stage, so it can be repeated on an existing case to compare
    prompt variants. Each run overwrites output/sigma/ and output/rules_invalid/
    (copy them aside to keep one). Fails (502) when no rule is valid after
    ``max_attempts`` calls.
    """
    try:
        result = run_sigmagen_for_case(origin, selection, timestamp, n_rules, prompt_variant,
                                       max_attempts)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))

    return {
        "status": "success",
        "origin": origin,
        **result,
    }


@router.post("/run_case_pipeline", tags=["test_list"])
def run_case_pipeline_endpoint(
    origin: str = Query(default="test"),
    selection: str = Query(default="latest"),
    timestamp: Optional[str] = None,
    background: bool = Query(default=False),
    dpi_attacks: Optional[List[str]] = Query(
        default=None,
        description="DPI analyzers to run: sqli, bruteforce, port_scan, slowloris, slowread, "
                    "rudy or all. Repeat the parameter or comma-separate. Default: bruteforce",
    ),
):
    """
    Manually (re-)run the whole case workflow — benign filter → DPI (the
    analyzers in ``dpi_attacks``, bruteforce by default) → correlator → SigmaGen →
    rules → STIX Builder (Frigate objects, SCO classifier, merge) → CTI — over an
    existing case, e.g. after a failed run or for testing.
    It is the same sequential pipeline that /func/trigger_case starts
    automatically.

    The case is resolved by origin (mirroring /func/trigger_case): ``selection``
    "latest" uses the most recent case for the origin, while "specific" resolves
    the case named by ``timestamp``. With ``background=false`` the call blocks
    until every stage has finished and returns the per-stage results; with
    ``background=true`` it returns immediately and progress can be followed in
    the case JSON under "pipeline_status".

    The run first resets the case (output/ deleted, output sections emptied), so
    a rerun starts from the acquired data only. Refused (409) when the case's data
    acquisition did not succeed.
    """
    try:
        attack_types = resolve_dpi_attacks(dpi_attacks)
        case_dir = get_case_dir(origin, selection, timestamp)
        case_file = get_case_file(origin, selection, timestamp)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    if not os.path.exists(case_file):
        raise HTTPException(status_code=404, detail=f"Case file not found: {case_file}")

    case_name = os.path.basename(case_dir)
    case_timestamp = case_name[len(f"Case_{origin}_"):]

    acquisition = read_case_info(case_name)["pipeline_status"]["acquisition"]
    if acquisition.get("state") != "done":
        raise HTTPException(status_code=409, detail=(
            f"Data acquisition of {case_name} is '{acquisition.get('state')}': "
            f"{acquisition.get('error', 'no error recorded')}"))

    if background:
        start_case_pipeline_thread(origin, case_timestamp, attack_types)
        return {
            "status": "started",
            "origin": origin,
            "case_name": case_name,
            "dpi_attacks": attack_types,
        }

    result = run_case_pipeline(origin, case_timestamp, attack_types)
    return {
        "status": "success" if not result["failed_stages"] else "partial_failure",
        "origin": origin,
        "dpi_attacks": attack_types,
        **result,
    }

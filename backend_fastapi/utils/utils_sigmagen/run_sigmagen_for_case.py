"""
Generate Sigma rules for a case by calling the SigmaGen service.

SigmaGen is a separate service that mounts the same DataProcessing volume. This
runner resolves the case's correlator bundles from case_info.json (INPUTS below)
and sends their case-relative paths to SigmaGen's ``POST /generate/case``, which
reads them itself, generates one set of rules per indicator and writes them back
into the case under
    {case_folder}/output/sigma/{bundle_stem}_sigma.json

The call is synchronous (the local LLM can take many minutes). Each output is
recorded in the case JSON under "sigmagen_output" — SigmaGen never reads or
writes case_info.json, so all case JSON access stays in this process.

Frigate logs: after that, the case's Frigate logs (FRIGATE_INPUTS) go to SigmaGen's
``POST /generate/weblog`` with the same correlator bundles (and their DPI JSONL),
whose indicators give the attacks. SigmaGen parses the logs into events, one file
per log type (the field names the rules match),
    {case_folder}/output/weblog/{stem}_{log_type}_events.jsonl
and writes one rule entry per indicator and log type its attack shows up in, the
model input describing the attack, the fields and the observed values, to
    {case_folder}/output/sigma/frigate_llm/{stem}_{log_type}_sigma.json       (the model's rule)
    {case_folder}/output/sigma/frigate_template/{stem}_{log_type}_sigma.json  (detection built in code)
also recorded under "sigmagen_output", so the rules step publishes them too.
SIGMAGEN_FRIGATE_SOURCES picks the sources ("llm,template" by default).

Retries (correlator rules and frigate_llm rules, separately): after a call, every
indicator / signal that was generated but has no valid rule is generated again
(SigmaGen's ``indicator_ids`` / ``signal_keys``; the others keep their entries), up
to SIGMAGEN_MAX_ATTEMPTS calls in total. Template rules are made once and are not
retried. Every invalid rule of every attempt is copied to
    {case_folder}/output/rules_invalid/attempt_N/{bundle_stem}__ruleNN.yml
    {case_folder}/output/rules_invalid/frigate_llm/attempt_N/{stem}__ruleNN.yml
for inspection only: the folder is not recorded in case_info and no stage reads it.
The stage fails when either LLM source had input but ends with no valid rule.

Configuration (environment):
    SIGMAGEN_URL      Base URL of SigmaGen. Default is the k8s service
                      http://forensic-analyser-sigmagen-service:8000;
                      docker-compose sets http://forensic-analyser-sigmagen:8001.
    SIGMAGEN_TIMEOUT  Read timeout in seconds for the generation call (default 7200).
    SIGMAGEN_MAX_ATTEMPTS  Generation calls in total per LLM source while some indicator /
                      signal has no valid rule (default 5).
    SIGMAGEN_FRIGATE_SOURCES  Frigate rule sources, comma-separated (default "llm,template");
                      empty turns the Frigate rules off.
"""

import json
import os
import re
import shutil
from typing import Callable, Optional

import requests

from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
INPUTS = (
    ("correlator_output", None),   # correlator STIX bundles; SigmaGen uses their indicators
)
# DPI events (JSONL) the bundles were correlated with: each bundle is sent with
# the one listed in its correlator_output "inputs" (used by the "v0"/"v1"/"v2" prompts).
DPI_INPUTS = (
    ("dpi_output", "jsonl_path"),
)

# Frigate logs, sent to SigmaGen's POST /generate/weblog: the SIEM rows (siem/frigate.json)
# and the test sets' container logs (extra_files/<attack>-logs.txt). Other files of these
# groups (frigate-request.txt, suricata.log, ...) are left out by FRIGATE_LOG_RE.
FRIGATE_INPUTS = (
    ("downloaded_data", "siem"),
    ("downloaded_data", "extra_files"),
)
FRIGATE_LOG_RE = re.compile(r"(?i)(frigate.*\.(json|log)|-logs\.txt)$")

SIGMAGEN_URL = os.getenv("SIGMAGEN_URL", "http://forensic-analyser-sigmagen-service:8000").rstrip("/")
SIGMAGEN_TIMEOUT = float(os.getenv("SIGMAGEN_TIMEOUT", "7200"))
# Prompt variant sent to SigmaGen ("full" / "v0" / "v1" / "v2"); unset: SigmaGen's own default.
SIGMAGEN_PROMPT_VARIANT = os.getenv("SIGMAGEN_PROMPT_VARIANT") or None
# Calls in total (the first included) per LLM source while some indicator / signal has no valid rule.
# 10: only the indicators / signals without a valid rule are generated again, so a
# retry costs one model call per unresolved one.
SIGMAGEN_MAX_ATTEMPTS = int(os.getenv("SIGMAGEN_MAX_ATTEMPTS", "5"))
# Frigate rule sources: "llm" (rules written by the model), "template" (detection built
# in code, title and description from the model). Empty: no Frigate rules.
SIGMAGEN_FRIGATE_SOURCES = [s.strip() for s in os.getenv("SIGMAGEN_FRIGATE_SOURCES", "llm,template").split(",")
                            if s.strip()]
# Invalid rules, kept for inspection only (not in case_info, read by no stage).
INVALID_RULES_FOLDER = "output/rules_invalid"
_CONNECT_TIMEOUT = 5


def _sigmagen_error(resp: requests.Response) -> str:
    """Best-effort error text from a SigmaGen response (FastAPI puts it in "detail")."""
    try:
        return str(resp.json().get("detail", resp.text))
    except ValueError:
        return resp.text


def _post_sigmagen(endpoint: str, case_name: str, body: dict) -> dict:
    """One synchronous SigmaGen call; raises RuntimeError when it does not succeed."""
    try:
        resp = requests.post(f"{SIGMAGEN_URL}{endpoint}", json=body,
                             timeout=(_CONNECT_TIMEOUT, SIGMAGEN_TIMEOUT))
    except requests.RequestException as e:
        raise RuntimeError(f"SigmaGen call failed for case {case_name}: {e}") from e
    if not resp.ok:
        # 404 here usually means SigmaGen does not mount this DataProcessing volume.
        raise RuntimeError(
            f"SigmaGen returned {resp.status_code} for case {case_name}: {_sigmagen_error(resp)}"
        )
    return resp.json()


def _generate(case_name: str, inputs: list, n_rules: int, prompt_variant: Optional[str],
              indicator_ids: Optional[list] = None) -> dict:
    """One POST /generate/case call (``indicator_ids``: only those again); raises
    RuntimeError when it does not succeed."""
    body = {"case_name": case_name, "n_rules": n_rules, "inputs": inputs,
            "prompt_variant": prompt_variant or SIGMAGEN_PROMPT_VARIANT}
    if indicator_ids is not None:
        body["indicator_ids"] = indicator_ids
    return _post_sigmagen("/generate/case", case_name, body)


def _read_entries(case_dir: str, file: dict) -> list:
    path = os.path.join(case_dir, file["output"])
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _entry_key(file: dict, entry: dict) -> str:
    """What a retry names an entry by: the indicator id, or '<log>#<signal_id>' for a Frigate target
    (signal_id = '<indicator_id>#<log_type>')."""
    return entry.get("indicator_id") or f"{file['input']}#{entry.get('signal_id')}"


def _keys_of(case_dir: str, file: dict) -> set:
    return {_entry_key(file, e) for e in _read_entries(case_dir, file)}


def _failed(case_dir: str, file: dict) -> int:
    """Entries of an output file whose generation raised (their ``error``)."""
    return sum(1 for e in _read_entries(case_dir, file) if e.get("error") and not e.get("duplicate_of"))


def _unresolved(case_dir: str, files: list) -> dict:
    """{output file: keys of its entries that were generated (not skipped, not a
    duplicate) but have no valid rule}; files without any are left out."""
    out = {}
    for file in files:
        keys = [_entry_key(file, e) for e in _read_entries(case_dir, file)
                if not e.get("skipped") and not e.get("duplicate_of")
                and not any(r.get("valid") for r in e.get("rules", []))]
        if keys:
            out[file["output"]] = keys
    return out


def _save_invalid_rules(case_dir: str, files: list, attempt: int, counts: dict,
                        folder: Optional[str] = None, only: Optional[list] = None) -> None:
    """
    Copy the invalid rules of one attempt's SigmaGen output files to
    INVALID_RULES_FOLDER/attempt_N/ (or INVALID_RULES_FOLDER/``folder``/), each
    headed by its validation errors as comments. Entries marked duplicate_of
    repeat another indicator's rules and are skipped; with ``only`` (a retry),
    so are the entries not generated again. Adds the number saved per output
    file to ``counts``.
    """
    attempt_dir = os.path.join(case_dir, INVALID_RULES_FOLDER, folder or f"attempt_{attempt}")
    for file in files:
        entries = _read_entries(case_dir, file)
        stem = os.path.basename(file["output"])
        stem = stem[:-len("_sigma.json")] if stem.endswith("_sigma.json") else os.path.splitext(stem)[0]
        number = 0
        for entry in entries:
            if entry.get("duplicate_of") or (only is not None and _entry_key(file, entry) not in only):
                continue
            for rule in entry.get("rules", []):
                if rule.get("valid"):
                    continue
                number += 1
                header = [f"indicator: {entry.get('indicator_id') or entry.get('signal_id')}",
                          f"model input: {entry.get('model_input')}"]
                header += [f"error: {e}" for e in rule.get("validation_errors", [])]
                # Every line commented (a "full" model input spans several lines) and
                # control characters replaced (it can quote raw packet payloads).
                header = ["# " + re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "?", line)
                          for text in header for line in str(text).split("\n")]
                os.makedirs(attempt_dir, exist_ok=True)
                with open(os.path.join(attempt_dir, f"{stem}__rule{number:02d}.yml"), "w",
                          encoding="utf-8") as f:
                    f.write("\n".join(header) + "\n" + (rule.get("yaml") or ""))
        counts[file["output"]] = counts.get(file["output"], 0) + number


def _generate_with_retries(case_dir: str, case_name: str, call: Callable[[Optional[list]], dict],
                           attempts_max: int, folder: Callable[[int], str], sent_field: str,
                           unit: str) -> dict:
    """
    ``call(None)`` generates every indicator/signal; while some of the generated ones
    have no valid rule, ``call(keys)`` generates only those again, up to
    ``attempts_max`` calls in total. Each attempt's invalid rules of the entries it
    generated go to INVALID_RULES_FOLDER/``folder(attempt)``/.

    Returns {result, files (last call's, with the whole files' rule counts), attempts,
    sent / sent_per_file (first call's), retried (keys generated again), unresolved
    ({output file: keys still without a valid rule}), invalid_saved}. Raises
    RuntimeError when the first call fails on everything it was sent.
    """
    keys: Optional[list] = None
    invalid_saved: dict = {}
    retried: list = []
    for attempt in range(1, attempts_max + 1):
        print(f"[*] Generating Sigma rules for case {case_name} via {SIGMAGEN_URL} "
              f"(attempt {attempt}/{attempts_max}"
              + (f", {len(keys)} {unit}(s) without a valid rule" if keys else "") + ")")
        result = call(keys)
        files = result.get("files", [])
        sent = sum(f[sent_field] for f in files)
        if attempt == 1:
            first_sent, sent_per_file = sent, {f["output"]: f[sent_field] for f in files}
            if sent and sum(f["failed"] for f in files) >= sent:
                raise RuntimeError(f"SigmaGen failed on all {sent} {unit}(s) of case {case_name}")
        _save_invalid_rules(case_dir, files, attempt, invalid_saved, folder=folder(attempt), only=keys)
        unresolved = _unresolved(case_dir, files)
        # Nothing sent (no input, or the retried entries were not found): a retry could not change that.
        if not unresolved or not sent:
            break
        keys = [k for ks in unresolved.values() for k in ks]
        retried.extend(k for k in keys if k not in retried)
        print(f"[!] {len(keys)} {unit}(s) of case {case_name} without a valid Sigma rule "
              f"(attempt {attempt}/{attempts_max})")
    return {"result": result, "files": files, "attempts": attempt, "sent": first_sent,
            "sent_per_file": sent_per_file, "retried": retried, "unresolved": unresolved,
            "invalid_saved": invalid_saved}


def _correlator_inputs(case_dir: str, case_data: dict) -> list:
    """The case's correlator bundles, each with the DPI JSONL it was correlated with:
    [{"bundle": ..., "dpi": ... or None}] (paths relative to the case folder)."""
    dpi_files = {case_rel_path(case_dir, p) for p in resolve_inputs(case_dir, case_data, DPI_INPUTS)}
    inputs = []
    for path in resolve_inputs(case_dir, case_data, INPUTS):
        bundle = case_rel_path(case_dir, path)
        sources = case_data["correlator_output"].get(bundle, {}).get("inputs", [])
        inputs.append({"bundle": bundle, "dpi": next((p for p in sources if p in dpi_files), None)})
    return inputs


def _run_dpi_sigmagen(case_dir: str, case_name: str, case_data: dict, n_rules: int,
                      prompt_variant: Optional[str], max_attempts: Optional[int]) -> dict:
    """
    Rules from the correlator indicators (POST /generate/case), retried per indicator
    while it has no valid rule; records each output under "sigmagen_output". Raises
    RuntimeError when SigmaGen is unreachable or rejects the case, fails on every
    indicator, or no indicator has a valid rule after the last attempt.
    """
    inputs = _correlator_inputs(case_dir, case_data)
    if not inputs:
        print(f"[!] No correlator output recorded for case {case_name}")
        return {"case_name": case_name, "files_processed": [], "total_rules": 0, "valid_rules": 0}

    # Fail fast when the service is down instead of waiting on the long timeout.
    try:
        requests.get(f"{SIGMAGEN_URL}/health", timeout=_CONNECT_TIMEOUT).raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"SigmaGen unreachable at {SIGMAGEN_URL}: {e}") from e

    attempts_max = max(1, max_attempts or SIGMAGEN_MAX_ATTEMPTS)
    shutil.rmtree(os.path.join(case_dir, INVALID_RULES_FOLDER), ignore_errors=True)
    run = _generate_with_retries(
        case_dir, case_name,
        lambda ids: _generate(case_name, inputs, n_rules, prompt_variant, ids),
        attempts_max, lambda n: f"attempt_{n}", "indicators_sent", "indicator")
    result, files, attempt, invalid_saved = run["result"], run["files"], run["attempts"], run["invalid_saved"]

    for entry in files:
        # Keyed by the case-relative output path, like the correlator's records.
        record_case_output(
            case_name=case_name,
            section="sigmagen_output",
            key=entry["output"],
            entry={
                "inputs": [entry["input"]],
                "prompt_variant": result.get("prompt_variant"),
                "indicators_found": entry["indicators_found"],
                "indicators_sent": run["sent_per_file"].get(entry["output"], 0),
                "indicators_skipped": entry.get("indicators_skipped", 0),
                "rules_generated": entry["rules_generated"],
                "valid_rules": entry["valid_rules"],
                "failed": _failed(case_dir, entry),
                "attempts": attempt,
                "retried": [k for k in run["retried"] if k in _keys_of(case_dir, entry)],
                "unresolved": run["unresolved"].get(entry["output"], []),
                "invalid_saved": invalid_saved.get(entry["output"], 0),
            },
        )

    processed = [f for f in files if f["indicators_found"]]
    valid_rules = sum(f["valid_rules"] for f in files)
    unresolved = sum(len(k) for k in run["unresolved"].values())
    if run["sent"] and not valid_rules:
        raise RuntimeError(
            f"No valid Sigma rule for case {case_name} after {attempt} attempt(s); "
            f"{sum(invalid_saved.values())} invalid rule(s) kept in {INVALID_RULES_FOLDER}/")

    total_rules = result.get("total_rules", 0)
    print(
        f"[✔] Sigma generation complete for case '{case_name}': "
        f"{len(processed)} bundle(s) with indicators, {total_rules} rule(s), "
        f"{valid_rules} valid, {attempt} attempt(s), {unresolved} indicator(s) without a valid rule."
    )

    return {
        "case_name": case_name,
        "files_processed": processed,
        "total_rules": total_rules,
        "valid_rules": valid_rules,
        "attempts": attempt,
        "unresolved": unresolved,
        "invalid_saved": sum(invalid_saved.values()),
    }


def _record_frigate_file(case_dir: str, case_name: str, entry: dict, extra: dict) -> None:
    record_case_output(
        case_name=case_name,
        section="sigmagen_output",
        key=entry["output"],
        entry={
            "inputs": [entry["input"]],
            "source": entry["source"],
            "prompt_variant": "weblog",
            "events": entry["events"],
            "events_parsed": entry["events_parsed"],
            "signals_found": entry["signals_found"],
            "signals_sent": entry["signals_sent"],
            "rules_generated": entry["rules_generated"],
            "valid_rules": entry["valid_rules"],
            "failed": _failed(case_dir, entry),
            **extra,
        },
    )


def _run_frigate_sigmagen(case_dir: str, case_name: str, case_data: dict, n_rules: int,
                          max_attempts: Optional[int]) -> dict:
    """
    Rules from the case's Frigate logs (POST /generate/weblog, with the case's
    correlator bundles for the attacks), one output file per log, log type and rule
    source, each recorded under "sigmagen_output":

    - "template" (output/sigma/frigate_template/): one call; invalid rules to
      INVALID_RULES_FOLDER/frigate_template/; a failed call is kept as
      "template_error" and does not fail the stage;
    - "llm" (output/sigma/frigate_llm/): retried per target (indicator and log
      type) while it has no valid rule, like the correlator path; invalid rules to
      INVALID_RULES_FOLDER/frigate_llm/attempt_N/.

    Returns this path's summary, with "error" when the LLM rules had targets but
    no valid rule after the last attempt, or their call failed. Raises
    RuntimeError when SigmaGen is unreachable.
    """
    logs = [case_rel_path(case_dir, p) for p in resolve_inputs(case_dir, case_data, FRIGATE_INPUTS)
            if FRIGATE_LOG_RE.search(os.path.basename(p))]
    summary = {"logs": logs, "sources": SIGMAGEN_FRIGATE_SOURCES, "files_processed": [],
               "total_rules": 0, "valid_rules": 0, "by_source": {}}
    if not logs or not SIGMAGEN_FRIGATE_SOURCES:
        print(f"[!] No Frigate rules for case {case_name}: "
              + ("no Frigate log in downloaded_data" if not logs else "SIGMAGEN_FRIGATE_SOURCES is empty"))
        return summary
    try:
        requests.get(f"{SIGMAGEN_URL}/health", timeout=_CONNECT_TIMEOUT).raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"SigmaGen unreachable at {SIGMAGEN_URL}: {e}") from e

    inputs = _correlator_inputs(case_dir, case_data)

    def call(sources: list, signal_keys: Optional[list] = None) -> dict:
        body = {"case_name": case_name, "logs": logs, "inputs": inputs, "n_rules": n_rules,
                "sources": sources}
        if signal_keys is not None:
            body["signal_keys"] = signal_keys
        return _post_sigmagen("/generate/weblog", case_name, body)

    files: list = []
    summary["skipped"] = []
    if "template" in SIGMAGEN_FRIGATE_SOURCES:
        print(f"[*] Frigate template rules for case {case_name} ({len(logs)} log(s))")
        shutil.rmtree(os.path.join(case_dir, INVALID_RULES_FOLDER, "frigate_template"), ignore_errors=True)
        try:
            result = call(["template"])
        except RuntimeError as e:  # not an LLM source: kept as a note, does not fail the stage
            summary["template_error"] = str(e)
        else:
            invalid_saved: dict = {}
            _save_invalid_rules(case_dir, result.get("files", []), 1, invalid_saved, folder="frigate_template")
            for entry in result.get("files", []):
                _record_frigate_file(case_dir, case_name, entry, {"invalid_saved": invalid_saved.get(entry["output"], 0)})
            files += result.get("files", [])
            summary["skipped"] += result.get("skipped", [])

    if "llm" in SIGMAGEN_FRIGATE_SOURCES:
        shutil.rmtree(os.path.join(case_dir, INVALID_RULES_FOLDER, "frigate_llm"), ignore_errors=True)
        try:
            run = _generate_with_retries(
                case_dir, case_name, lambda keys: call(["llm"], keys),
                max(1, max_attempts or SIGMAGEN_MAX_ATTEMPTS), lambda n: f"frigate_llm/attempt_{n}",
                "signals_sent", "Frigate signal")
        except RuntimeError as e:
            summary["error"] = str(e)
        else:
            for entry in run["files"]:
                _record_frigate_file(case_dir, case_name, entry, {
                    "signals_sent": run["sent_per_file"].get(entry["output"], 0),
                    "attempts": run["attempts"],
                    "retried": [k for k in run["retried"] if k in _keys_of(case_dir, entry)],
                    "unresolved": run["unresolved"].get(entry["output"], []),
                    "invalid_saved": run["invalid_saved"].get(entry["output"], 0),
                })
            files += run["files"]
            summary["skipped"] += run["result"].get("skipped", [])
            llm_valid = sum(f["valid_rules"] for f in run["files"])
            summary["llm_attempts"] = run["attempts"]
            summary["llm_unresolved"] = sum(len(k) for k in run["unresolved"].values())
            if run["sent"] and not llm_valid:
                summary["error"] = (f"no valid LLM rule from the Frigate logs after {run['attempts']} "
                                    f"attempt(s)")

    for entry in files:
        counts = summary["by_source"].setdefault(entry["source"], {"total_rules": 0, "valid_rules": 0})
        counts["total_rules"] += entry["rules_generated"]
        counts["valid_rules"] += entry["valid_rules"]
    summary.update(
        files_processed=[f for f in files if f["signals_found"]],
        total_rules=sum(f["rules_generated"] for f in files),
        valid_rules=sum(f["valid_rules"] for f in files),
    )
    print(f"[✔] Frigate Sigma rules for case '{case_name}': "
          + ", ".join(f"{s} {c['valid_rules']}/{c['total_rules']} valid" for s, c in summary["by_source"].items()))
    return summary


def run_sigmagen_for_case(origin: str = "test",
                          selection: str = "latest",
                          timestamp: Optional[str] = None,
                          n_rules: int = 1,
                          prompt_variant: Optional[str] = None,
                          max_attempts: Optional[int] = None) -> dict:
    """
    Generate Sigma rules for a case via SigmaGen, from three sources:

    - the correlator indicators: resolves the case via ``get_case_dir`` (origin +
      latest/specific) and its INPUTS from case_info.json, checks that SigmaGen is
      reachable, calls ``POST {SIGMAGEN_URL}/generate/case`` with the case name and
      those inputs, and records each output file SigmaGen reports under "sigmagen_output";
    - the Frigate logs (FRIGATE_INPUTS), ``POST {SIGMAGEN_URL}/generate/weblog``:
      rules written by the model ("frigate_llm") and rules whose detection is
      built in code with a model-written title and description ("frigate_template"),
      also recorded under "sigmagen_output".

    The two LLM sources (correlator, frigate_llm) are retried per indicator / signal:
    the ones without a valid rule are generated again, up to ``max_attempts`` calls.

    Parameters
    ----------
    origin     Case origin ("trust", "cti", "test"); selects the case family.
    selection  "latest" (default) uses the most recent case for the origin;
               "specific" resolves the case named by ``timestamp``.
    timestamp  Required when ``selection == "specific"``; the %Y%m%d_%H%M%S_<id>
               stamp identifying the exact case.
    n_rules    Rules to generate per indicator (1-5).
    prompt_variant  "full", "v0", "v1" or "v2"; default SIGMAGEN_PROMPT_VARIANT, else SigmaGen's default.
    max_attempts    Calls in total per LLM source while some indicator / signal has no
                    valid rule; default SIGMAGEN_MAX_ATTEMPTS.

    Returns a summary dict: the correlator path's counts at the top level, the
    Frigate path's under "frigate". ``files_processed`` lists only the bundles that
    had indicators and the Frigate files that had signals, so the pipeline treats
    a case with nothing to send as "no input".

    Raises
    ------
    FileNotFoundError  If the case folder or case JSON is missing.
    RuntimeError       After both paths ran, if either LLM source had input but
                       ended with no valid rule (or its calls failed): the
                       correlator rules (SigmaGen unreachable, case rejected, every
                       indicator failed, no valid rule after ``max_attempts``) or
                       the frigate_llm rules. Template rules never prevent this.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)
    summary = {"case_name": case_name, "files_processed": [], "total_rules": 0, "valid_rules": 0}
    errors = []
    try:
        summary = _run_dpi_sigmagen(case_dir, case_name, case_data, n_rules, prompt_variant,
                                    max_attempts)
    except RuntimeError as e:
        errors.append(f"correlator rules: {e}")
    try:
        frigate = _run_frigate_sigmagen(case_dir, case_name, case_data, n_rules, max_attempts)
    except RuntimeError as e:
        frigate = {"files_processed": [], "total_rules": 0, "valid_rules": 0, "error": str(e)}
    if frigate.get("error"):
        errors.append(f"Frigate LLM rules: {frigate['error']}")
    if errors:
        raise RuntimeError("; ".join(errors))

    summary["files_processed"] = summary["files_processed"] + frigate.pop("files_processed")
    summary["frigate"] = frigate
    return summary

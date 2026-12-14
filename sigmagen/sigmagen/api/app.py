"""FastAPI application for SigmaGen — REST API for Sigma rule generation."""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Literal, Optional, Union

import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sigmagen.api.case_input import (
    attack_names,
    indicator_src_ip,
    model_input as build_model_input,
    read_dpi_events,
    techniques_for,
)
from sigmagen.api.templates import llm_text_fields, template_detection, template_rule
from sigmagen.api.weblog import constrain_llm_rule, repair_rule_text
from sigmagen.logs import parse_frigate_log, write_events
from sigmagen.logs.targets import build_targets
from sigmagen.config import (
    CASES_DIR, EMBEDDING_MODEL, LLM_PROVIDER, OLLAMA_MODEL, OLLAMA_URL, PROMPT_VARIANT,
)
from sigmagen.embeddings.pipeline import get_collection_stats
from sigmagen.generation.generator import SigmaGenGenerator, ollama_model_available, set_header_fields
from sigmagen.retrieval.retriever import SigmaGenRetriever
from sigmagen.validation.validator import validate_sigma_rule

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------


PromptVariant = Literal["full", "v0", "v1", "v2"]


class GenerateRequest(BaseModel):
    """Request body for rule generation."""

    technique_id: Optional[str] = None
    telemetry: Optional[str] = None
    n_rules: int = Field(default=1, ge=1, le=5)
    prompt_variant: Optional[PromptVariant] = Field(
        default=None,
        description="'full' (RAG prompt) or 'v0'/'v1'/'v2' (the local model's training format: "
                    "'Write a Sigma rule that detects: <telemetry>', the text as given). "
                    "Default: SIGMAGEN_PROMPT_VARIANT.",
    )


class RuleOutput(BaseModel):
    """A single generated Sigma rule."""

    yaml: str
    title: str
    level: str
    technique_ids: list[str]
    valid: bool
    validation_errors: list[str]
    model_yaml: str = Field(default="", description="The model's YAML before the header fields were set")
    header_fields: list[str] = Field(default_factory=list, description="Fields set or removed in code")


class GenerateResponse(BaseModel):
    """Response body for rule generation."""

    rules: list[RuleOutput]
    technique_ids: list[str]
    retrieval_context: dict


class CaseInput(BaseModel):
    """A correlator bundle and the DPI events file it was correlated with."""

    bundle: str = Field(..., description="Correlator STIX bundle, relative to the case folder")
    dpi: Optional[str] = Field(default=None, description="DPI JSONL (dpi_events.json), relative to the case folder")


class CaseGenerateRequest(BaseModel):
    """Request body for rule generation over a forensic case."""

    case_name: str = Field(..., description="Case folder name, e.g. Case_test_20261009_110732")
    n_rules: int = Field(default=1, ge=1, le=5)
    inputs: Optional[list[Union[CaseInput, str]]] = Field(
        default=None,
        description="Correlator bundles to use, as paths relative to the case folder: "
                    "{'bundle': ..., 'dpi': ...} pairs (dpi = the DPI JSONL the bundle was "
                    "correlated with, needed by 'v0'/'v1'/'v2') or plain bundle paths. "
                    "Omitted: every output/correlator/*.json of the case, without DPI.",
    )
    prompt_variant: Optional[PromptVariant] = Field(
        default=None,
        description="'full': each indicator's description through the RAG prompt. "
                    "'v0': the DPI attack type of the indicator's IP through the model's "
                    "training format. 'v1': the same plus the observed network behaviour "
                    "and port from the DPI evidence. 'v2': v0 plus the attack's ATT&CK technique. "
                    "Default: SIGMAGEN_PROMPT_VARIANT.",
    )
    dry_run: bool = Field(
        default=False,
        description="Only show, per indicator, the model input and the exact prompt "
                    "(with its token count); nothing is generated or written.",
    )
    indicator_ids: Optional[list[str]] = Field(
        default=None,
        description="Retry: generate only these indicators again. Every other indicator keeps "
                    "its entry from the existing output file (a duplicate of a regenerated "
                    "indicator takes its new rules). Omitted: generate every indicator.",
    )


class CaseFileResult(BaseModel):
    """Outcome for one correlator bundle of a case (paths relative to the case folder)."""

    input: str
    output: str
    indicators_found: int
    indicators_sent: int
    indicators_skipped: int = 0
    rules_generated: int
    valid_rules: int
    failed: int


class CaseGenerateResponse(BaseModel):
    """Response body for case rule generation."""

    case_name: str
    prompt_variant: str
    files: list[CaseFileResult]
    total_rules: int
    previews: Optional[list[dict]] = Field(
        default=None, description="dry_run only: per indicator, the model input and prompt")


WeblogSource = Literal["llm", "template"]
# Subfolder of output/sigma/ each weblog rule source writes to.
WEBLOG_OUTPUT_FOLDERS: dict[str, str] = {"llm": "frigate_llm", "template": "frigate_template"}


class WeblogGenerateRequest(BaseModel):
    """Request body for rule generation from a case's Frigate logs."""

    case_name: str = Field(..., description="Case folder name, e.g. Case_test_20261009_110732")
    logs: list[str] = Field(
        ..., description="Frigate log files relative to the case folder: the container log as "
                         "text (e.g. extra_files/sqli-logs.txt) or SIEM rows (e.g. siem/frigate.json)")
    inputs: Optional[list[Union[CaseInput, str]]] = Field(
        default=None,
        description="Correlator bundles whose indicators give the attacks, as for /generate/case: "
                    "{'bundle': ..., 'dpi': ...} pairs (the DPI JSONL gives the attack names and "
                    "times) or bundle paths. Omitted: every output/correlator/*.json, without DPI.")
    n_rules: int = Field(default=1, ge=1, le=5, description="LLM-written rules per target ('llm')")
    sources: list[WeblogSource] = Field(
        default=["llm", "template"],
        description="'llm': the model writes each target's rule, held to the target's logsource "
                    "and the log type's fields, with mechanical repairs. 'template': the detection "
                    "is built in code from the attack's observed events (api/templates.py); the "
                    "model writes only title, description, level and falsepositives.")
    dry_run: bool = Field(default=False, description="Only show each target's model input and prompt")
    signal_keys: Optional[list[str]] = Field(
        default=None,
        description="Retry: generate only these targets again, as '<log>#<indicator_id>#<log_type>'. "
                    "Every other target keeps its entry from the existing output file (a duplicate "
                    "of a regenerated target takes its new rules). Omitted: generate every target.")


class WeblogFileResult(BaseModel):
    """Outcome for one Frigate log, log type and rule source (paths relative to the case
    folder). The signals_* counts are of targets (one per indicator and log type)."""

    input: str
    source: str
    log_type: str
    output: str
    events: str
    events_parsed: int
    signals_found: int
    signals_sent: int
    rules_generated: int
    valid_rules: int
    failed: int


class WeblogGenerateResponse(BaseModel):
    """Response body for weblog rule generation."""

    case_name: str
    files: list[WeblogFileResult]
    skipped: list[dict] = Field(
        default_factory=list,
        description="Logs without a Frigate line, indicators and log types without a target, "
                    "and sources not run, each with the reason")
    total_rules: int
    previews: Optional[list[dict]] = Field(
        default=None, description="dry_run only: per target, the model input, statistics and prompt")


class StatusResponse(BaseModel):
    """Response body for status endpoint."""

    status: str
    collections: dict[str, int]
    llm_provider: str
    embedding_model: str
    # LLM_PROVIDER=ollama only: the model name, and whether the server lists it
    ollama_model: Optional[str] = None
    ollama_model_available: Optional[bool] = None


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SigmaGen",
    description="AI-powered Sigma rule generation using MITRE ATT&CK and RAG",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def _startup_check() -> None:
    """Validate that ChromaDB collections exist and have documents."""
    stats = get_collection_stats()
    empty = [name for name, count in stats.items() if count == 0]
    if empty:
        import warnings

        warnings.warn(
            f"The following collections are empty: {', '.join(empty)}. "
            f"Run 'sigmagen ingest all' to populate them before using the API.",
            stacklevel=1,
        )
    if LLM_PROVIDER == "ollama" and ollama_model_available() is not True:
        import warnings

        warnings.warn(
            f"Ollama model '{OLLAMA_MODEL}' not found at '{OLLAMA_URL}' (or the server is "
            f"unreachable): generation will fail until it is available.",
            stacklevel=1,
        )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict:
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/status", response_model=StatusResponse)
async def status() -> StatusResponse:
    """Return collection stats and configuration."""
    stats = get_collection_stats()
    all_ready = all(v > 0 for v in stats.values())
    ollama = LLM_PROVIDER == "ollama"
    return StatusResponse(
        status="ready" if all_ready else "needs_ingestion",
        collections=stats,
        llm_provider=LLM_PROVIDER,
        embedding_model=EMBEDDING_MODEL,
        ollama_model=OLLAMA_MODEL if ollama else None,
        ollama_model_available=ollama_model_available() if ollama else None,
    )


def _to_rule_outputs(results) -> tuple[list[RuleOutput], list[str]]:
    """Map generator results to API rules plus their sorted, unique technique IDs."""
    all_technique_ids: list[str] = []
    rules: list[RuleOutput] = []
    for r in results:
        rules.append(
            RuleOutput(
                yaml=r.raw_yaml,
                title=r.parsed.get("title", "Untitled"),
                level=r.parsed.get("level", ""),
                technique_ids=r.technique_ids,
                valid=r.valid,
                validation_errors=r.validation_errors,
                model_yaml=r.model_yaml,
                header_fields=r.header_fields,
            )
        )
        all_technique_ids.extend(r.technique_ids)
    return rules, sorted(set(all_technique_ids))


@app.post("/generate", response_model=GenerateResponse)
def generate(req: GenerateRequest) -> GenerateResponse:
    """Generate Sigma rules from a technique ID or telemetry description.

    Plain ``def`` on purpose: generation blocks for a long time, so FastAPI runs it
    in its threadpool and the event loop (and /health) stays responsive.
    """
    technique = (req.technique_id or "").strip()
    telemetry = (req.telemetry or "").strip()

    if technique and telemetry:
        raise HTTPException(
            status_code=422,
            detail="Provide either 'technique_id' or 'telemetry', not both.",
        )
    if not technique and not telemetry:
        raise HTTPException(
            status_code=422,
            detail="Provide either 'technique_id' or 'telemetry'.",
        )

    input_text = technique or telemetry

    try:
        generator = SigmaGenGenerator()
        results = generator.generate(input_text, n_rules=req.n_rules,
                                     prompt_variant=req.prompt_variant)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    rules, technique_ids = _to_rule_outputs(results)

    return GenerateResponse(
        rules=rules,
        technique_ids=technique_ids,
        retrieval_context={
            "input": input_text,
            "n_rules_requested": req.n_rules,
            "prompt_variant": req.prompt_variant or PROMPT_VARIANT,
        },
    )


def _resolve_case_dir(case_name: str) -> Path:
    """Map a case name to its folder under CASES_DIR; 422 on bad names, 404 if missing."""
    name = (case_name or "").strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise HTTPException(status_code=422, detail=f"Invalid case_name: {case_name!r}")
    root = CASES_DIR.resolve()
    case_dir = (root / name).resolve()
    if case_dir.parent != root:
        raise HTTPException(status_code=422, detail=f"Invalid case_name: {case_name!r}")
    if not case_dir.is_dir():
        raise HTTPException(status_code=404, detail=f"Case not found: {name} (in {root})")
    return case_dir


def _case_file(case_dir: Path, rel: str) -> Path:
    """Map a case-relative path to a file inside the case folder; 422 otherwise."""
    path = (case_dir / str(rel).replace("\\", "/")).resolve()
    if case_dir not in path.parents or not path.is_file():
        raise HTTPException(status_code=422, detail=f"Input is not a file inside the case: {rel!r}")
    return path


def _resolve_case_inputs(case_dir: Path,
                         inputs: list[Union[CaseInput, str]]) -> list[tuple[Path, Optional[Path]]]:
    """(bundle, dpi or None) paths for the request's inputs; 422 for paths outside the case."""
    pairs = []
    for item in inputs:
        if isinstance(item, str):
            item = CaseInput(bundle=item)
        pairs.append((_case_file(case_dir, item.bundle),
                      _case_file(case_dir, item.dpi) if item.dpi else None))
    return pairs


def _existing_entries(path: Path, key: str) -> dict[str, dict]:
    """Entries of an existing output file by ``key`` ({} without a readable file)."""
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return {e[key]: e for e in entries if isinstance(e, dict) and e.get(key)}


def _kept_entry(entry: dict, regenerated: dict[str, dict]) -> dict:
    """An entry kept from the previous output file on a retry; a duplicate of an entry
    regenerated in this call takes its new rules."""
    entry = dict(entry)
    prev = regenerated.get(entry.get("duplicate_of"))
    if prev is not None:
        entry.update(rules=prev["rules"], technique_ids=prev["technique_ids"], error=prev["error"])
    return entry


@app.post("/generate/case", response_model=CaseGenerateResponse)
def generate_case(req: CaseGenerateRequest) -> CaseGenerateResponse:
    """Generate Sigma rules for every correlator indicator in a forensic case.

    Reads the correlator STIX bundles listed in ``inputs`` (paths relative to the
    case folder, as the backend resolves them from its case JSON, each optionally
    paired with its DPI JSONL) — or, when omitted,
    {CASES_DIR}/{case_name}/output/correlator/*.json — builds each indicator's
    model input for the prompt variant (see ``case_input.model_input``), and writes one result
    file per bundle to {CASES_DIR}/{case_name}/output/sigma/{bundle_stem}_sigma.json.

    Synchronous and plain ``def``, like /generate. Indicators with the same model
    input are generated once (the rest get ``duplicate_of``); indicators without
    an input for the variant are recorded as skipped. One failing indicator is
    recorded with its error and does not stop the rest. With ``dry_run`` nothing
    is generated or written: the response lists each indicator's input and prompt.
    The case JSON is left to the backend.

    With ``indicator_ids`` (a retry) only those indicators are generated again; the
    others keep their entries from the existing output files. ``indicators_sent`` and
    ``failed`` then count this call only; the rule counts are the whole file's.
    """
    case_dir = _resolve_case_dir(req.case_name)
    retry = set(req.indicator_ids) if req.indicator_ids is not None else None
    regenerated: dict[str, dict] = {}  # indicator id -> entry generated in this call
    if req.inputs is not None:
        pairs = _resolve_case_inputs(case_dir, req.inputs)
    else:
        pairs = [(p, None) for p in sorted((case_dir / "output" / "correlator").glob("*.json"))]
    try:
        variant = SigmaGenGenerator.resolve_variant(req.prompt_variant)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    output_dir = case_dir / "output" / "sigma"

    generator: Optional[SigmaGenGenerator] = None
    seen: dict[str, dict] = {}  # model input -> generated entry (dedup across bundles)
    files: list[CaseFileResult] = []
    previews: list[dict] = []
    total_rules = 0

    for bundle_path, dpi_path in pairs:
        try:
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("Skipping unreadable bundle %s: %s", bundle_path, exc)
            continue
        objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
        indicators = [o for o in objects if isinstance(o, dict) and o.get("type") == "indicator"]
        dpi_events = read_dpi_events(dpi_path)
        rel_bundle = bundle_path.relative_to(case_dir).as_posix()
        output_path = output_dir / f"{bundle_path.stem}_sigma.json"
        existing = _existing_entries(output_path, "indicator_id") if retry is not None else {}

        entries: list[dict] = []
        sent = skipped = rules_count = valid_count = failed = 0
        for ind in indicators:
            if retry is not None and ind.get("id") not in retry and ind.get("id") in existing:
                entry = _kept_entry(existing[ind["id"]], regenerated)
                skipped += 1 if entry.get("skipped") else 0
                rules_count += len(entry["rules"])
                valid_count += sum(1 for r in entry["rules"] if r.get("valid"))
                entries.append(entry)
                continue
            src_ip = indicator_src_ip(ind)
            model_input, input_source = build_model_input(variant, ind, src_ip, dpi_events)
            # The indicator's ATT&CK techniques, set as the rules' tags by the header step.
            techniques = techniques_for(attack_names(ind, src_ip, dpi_events)[0])
            entry = {
                "indicator_id": ind.get("id"),
                "src_ip": src_ip,
                "description": ind.get("description"),
                "prompt_variant": variant,
                "model_input": model_input,
                "input_source": input_source,
                "attack_techniques": [t["id"] for t in techniques],
                "rules": [],
                "technique_ids": [],
                "error": None,
            }
            if model_input is None:
                skipped += 1
                entry["skipped"] = f"no model input for prompt variant '{variant}'"
            elif model_input in seen:
                prev = seen[model_input]
                entry.update(rules=prev["rules"], technique_ids=prev["technique_ids"],
                             error=prev["error"], duplicate_of=prev["indicator_id"])
            else:
                sent += 1
                try:
                    if generator is None:
                        generator = SigmaGenGenerator()
                    if req.dry_run:
                        system_prompt, user_prompt = generator.build_prompt(model_input, variant)
                        previews.append({
                            "bundle": rel_bundle,
                            "indicator_id": ind.get("id"),
                            "src_ip": src_ip,
                            "model_input": model_input,
                            "input_source": input_source,
                            "system_prompt": system_prompt,
                            "user_prompt": user_prompt,
                            "prompt_tokens": generator.count_prompt_tokens(system_prompt, user_prompt),
                        })
                    else:
                        rules, technique_ids = _to_rule_outputs(
                            generator.generate(model_input, n_rules=req.n_rules,
                                               prompt_variant=variant, techniques=techniques))
                        entry.update(rules=[r.model_dump() for r in rules],
                                     technique_ids=technique_ids)
                except Exception as exc:  # one indicator must not fail the whole case
                    log.exception("Generation failed for %s", ind.get("id"))
                    entry["error"] = f"{type(exc).__name__}: {exc}"
                seen[model_input] = entry
                regenerated[ind.get("id")] = entry
            if entry["error"]:
                failed += 1
            rules_count += len(entry["rules"])
            valid_count += sum(1 for r in entry["rules"] if r.get("valid"))
            entries.append(entry)

        if not req.dry_run:
            output_dir.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")

        total_rules += rules_count
        files.append(CaseFileResult(
            input=rel_bundle,
            output=output_path.relative_to(case_dir).as_posix(),
            indicators_found=len(indicators),
            indicators_sent=sent,
            indicators_skipped=skipped,
            rules_generated=rules_count,
            valid_rules=valid_count,
            failed=failed,
        ))

    return CaseGenerateResponse(case_name=case_dir.name, prompt_variant=variant, files=files,
                                total_rules=total_rules,
                                previews=previews if req.dry_run else None)


# The model's prompt format for weblog signals (the card prompt; no retrieval).
_WEBLOG_PROMPT_VARIANT = "v0"


def _dump_rule(parsed: dict) -> str:
    return yaml.safe_dump(parsed, default_flow_style=False, sort_keys=False,
                          allow_unicode=True, width=1000)


def _weblog_stem(rel: str) -> str:
    """'extra_files/sqli-logs.txt' -> 'extra_files_sqli-logs': unique per input file."""
    path = Path(rel)
    stem = f"{path.parent.name}_{path.stem}" if path.parent.name else path.stem
    return re.sub(r"[^\w.-]+", "_", stem)


def _weblog_llm_rules(generator: SigmaGenGenerator, target: dict, n_rules: int) -> list[dict]:
    """'llm': the model writes the rule; constrain_llm_rule holds it to the target's events.
    A rule whose YAML does not parse is parsed again after repair_rule_text, when that
    changes it (the model's own text stays in ``model_yaml``)."""
    rules = []
    for result in generator.generate(target["model_input"], n_rules=n_rules,
                                     prompt_variant=_WEBLOG_PROMPT_VARIANT,
                                     techniques=target["techniques"]):
        if not result.parsed and result.model_yaml:
            text, repaired = repair_rule_text(result.model_yaml)
            if repaired:
                again = SigmaGenGenerator._parse_and_validate(text, target["techniques"])
                if again.parsed:
                    again.model_yaml = result.model_yaml
                    again.header_fields = repaired + again.header_fields
                    result = again
        if result.parsed:
            parsed, changed, errors = constrain_llm_rule(result.parsed, target)
            validation = validate_sigma_rule(parsed)
            result.parsed = parsed
            result.raw_yaml = _dump_rule(parsed)
            result.header_fields = result.header_fields + changed
            result.validation_errors = validation.errors + errors
            result.valid = validation.valid and not errors
        rules.extend(r.model_dump() for r in _to_rule_outputs([result])[0])
    return rules


def _weblog_template_rule(generator: Optional[SigmaGenGenerator], target: dict,
                          detection: dict, facts: list[str]) -> dict:
    """'template': detection from code (template_detection); title, description, level and
    falsepositives from one model rule when sensible (llm_text_fields), else the defaults.
    Without a generator, or when the model fails, the rule is built from the defaults."""
    notes: list[str] = []
    fields: dict = {}
    model_yaml = ""
    try:
        if generator is None:
            raise RuntimeError("no generator")
        results = generator.generate(target["model_input"], n_rules=1,
                                     prompt_variant=_WEBLOG_PROMPT_VARIANT)
        first = results[0] if results else None
        if first is not None and first.parsed:
            fields, notes = llm_text_fields(first.parsed, target)
            model_yaml = first.model_yaml
        else:
            notes.append("llm rule did not parse: "
                         + "; ".join(first.validation_errors if first else ["no output"]))
    except Exception as exc:  # the template rule never depends on the model
        log.warning("Weblog template text generation failed for %s: %s", target["id"], exc)
        notes.append(f"llm failed: {type(exc).__name__}: {exc}")
    rule, sources = template_rule(target, json.loads(json.dumps(detection)), facts, fields)
    parsed, header_fields = set_header_fields(rule, target["techniques"])
    validation = validate_sigma_rule(parsed)
    return {
        **RuleOutput(
            yaml=_dump_rule(parsed),
            title=parsed["title"],
            level=parsed["level"],
            technique_ids=[t["id"] for t in target["techniques"]],
            valid=validation.valid,
            validation_errors=validation.errors,
            model_yaml=model_yaml,
            header_fields=header_fields,
        ).model_dump(),
        "field_sources": sources,
        "llm_notes": notes,
    }


def _weblog_targets(case_dir: Path, req: WeblogGenerateRequest, events: list[dict],
                    rel_log: str) -> tuple[list[dict], list[dict]]:
    """The log's targets from every indicator of the request's bundles, and the
    indicators / log types without one (with the reason)."""
    if req.inputs is not None:
        pairs = _resolve_case_inputs(case_dir, req.inputs)
    else:
        pairs = [(p, None) for p in sorted((case_dir / "output" / "correlator").glob("*.json"))]
    if not pairs:
        return [], [{"input": rel_log, "reason": "no correlator bundle: no attack to describe"}]
    targets, skipped, seen_ids = [], [], set()
    for bundle_path, dpi_path in pairs:
        try:
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("Skipping unreadable bundle %s: %s", bundle_path, exc)
            continue
        objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
        indicators = [o for o in objects if isinstance(o, dict) and o.get("type") == "indicator"]
        if not indicators:
            skipped.append({"input": rel_log, "bundle": bundle_path.relative_to(case_dir).as_posix(),
                            "reason": "the correlator bundle has no indicator"})
        dpi_events = read_dpi_events(dpi_path)
        for ind in indicators:
            found, left_out = build_targets(ind, dpi_events, events)
            targets += [t for t in found if t["id"] not in seen_ids]
            seen_ids.update(t["id"] for t in found)
            skipped += [{"input": rel_log, **s} for s in left_out]
    return targets, skipped


@app.post("/generate/weblog", response_model=WeblogGenerateResponse)
def generate_weblog(req: WeblogGenerateRequest) -> WeblogGenerateResponse:
    """Generate Sigma rules from the Frigate logs of a forensic case.

    For each log in ``logs`` (paths relative to the case folder): parses it with the
    Frigate parsers (``sigmagen.logs``) into events, written one file per log type to
    {case}/output/weblog/{stem}_{log_type}_events.jsonl (the field names the rules
    use). The attacks come from the correlator indicators of ``inputs``: each gives
    one target per log type its attack shows up in (``sigmagen.logs.targets``), with
    statistics of the observed values in its model input. Per rule source, one entry
    per target goes to {case}/output/sigma/{frigate_llm|frigate_template}/{stem}_{log_type}_sigma.json,
    in the entry format of /generate/case (``indicator_id`` is null so the backend
    keys entries by ``signal_id`` = '<indicator_id>#<log_type>'; ``source_indicator_id``
    names the indicator). 'llm': the model writes the rule (``_weblog_llm_rules``);
    'template': the detection is built in code from the target's events
    (``api/templates.py``), the model writes only the text fields; a target without a
    template (no anchor observed) is listed in ``skipped``.

    Synchronous and plain ``def``, like /generate/case. A target with the same model
    input ('llm') or the same detection ('template') as an earlier one gets
    ``duplicate_of``; one failing target is recorded with its error and does not stop
    the rest. Logs without a Frigate line, and indicators and log types without a
    target, are listed in ``skipped``. With
    ``dry_run`` nothing is generated or written. The case JSON is left to the backend.

    With ``signal_keys`` (a retry) only those targets are generated again; the others
    keep their entries from the existing output files. ``signals_sent`` and ``failed``
    then count this call only; the rule counts are the whole file's.
    """
    case_dir = _resolve_case_dir(req.case_name)
    retry = set(req.signal_keys) if req.signal_keys is not None else None
    regenerated: dict[str, dict] = {}  # '<log>#<target id>' -> entry generated in this call
    logs = [(rel, _case_file(case_dir, rel)) for rel in req.logs]
    sources = list(dict.fromkeys(req.sources))

    generator: Optional[SigmaGenGenerator] = None
    seen: dict[str, dict] = {}  # model input -> first entry
    files: list[WeblogFileResult] = []
    skipped: list[dict] = []
    previews: list[dict] = []
    total_rules = 0

    for rel, path in logs:
        rel_log = path.relative_to(case_dir).as_posix()
        events = parse_frigate_log(path)["events"]
        if not events:
            skipped.append({"input": rel_log, "reason": "no Frigate line"})
            continue
        stem = _weblog_stem(rel_log)
        weblog_dir = case_dir / "output" / "weblog"
        if not req.dry_run:
            write_events(events, weblog_dir, stem)
        targets, left_out = _weblog_targets(case_dir, req, events, rel_log)
        skipped += left_out
        by_type: dict[str, list[dict]] = {}
        for target in targets:
            by_type.setdefault(target["log_type"], []).append(target)

        for source in sources:
            for log_type, type_targets in by_type.items():
                output_path = (case_dir / "output" / "sigma" / WEBLOG_OUTPUT_FOLDERS[source]
                               / f"{stem}_{log_type}_sigma.json")
                existing = _existing_entries(output_path, "signal_id") if retry is not None else {}
                entries: list[dict] = []
                sent = rules_count = valid_count = failed = found = 0
                for target in type_targets:
                    detection, facts = None, []
                    if source == "template":
                        detection, facts, reason = template_detection(target["attack"], log_type,
                                                                      target["_events"])
                        if detection is None:
                            skipped.append({"input": rel_log, "source": "template",
                                            "indicator_id": target["indicator_id"],
                                            "log_type": log_type, "reason": reason})
                            continue
                    found += 1
                    target_key = f"{rel_log}#{target['id']}"
                    if retry is not None and target_key not in retry and target["id"] in existing:
                        entry = _kept_entry(existing[target["id"]], regenerated)
                        rules_count += len(entry["rules"])
                        valid_count += sum(1 for r in entry["rules"] if r.get("valid"))
                        entries.append(entry)
                        continue
                    entry = {
                        "indicator_id": None,
                        "signal_id": target["id"],
                        "source_indicator_id": target["indicator_id"],
                        "src_ip": target["src_ip"],
                        "attack": target["attack"],
                        "log_type": log_type,
                        "events_matched": target["events"],
                        "attack_window": target["window"],
                        "stats": target["stats"],
                        "correlation": target["correlation"],
                        "prompt_variant": "weblog",
                        "rule_source": source,
                        "model_input": target["model_input"],
                        "input_source": "frigate statistics",
                        "attack_techniques": [t["id"] for t in target["techniques"]],
                        "rules": [],
                        "technique_ids": [t["id"] for t in target["techniques"]],
                        "error": None,
                    }
                    if detection is not None:
                        entry["template_facts"] = facts
                    # Same model input (llm), or same logsource and detection (template): generated once.
                    key = (target["model_input"] if source == "llm"
                           else json.dumps([source, target["logsource"], detection], sort_keys=True))
                    if key in seen:
                        prev = seen[key]
                        entry.update(rules=prev["rules"], error=prev["error"],
                                     duplicate_of=f"{prev['_log']}#{prev['signal_id']}")
                    else:
                        sent += 1
                        try:
                            if generator is None:
                                generator = SigmaGenGenerator()
                            if req.dry_run:
                                system_prompt, user_prompt = generator.build_prompt(
                                    target["model_input"], _WEBLOG_PROMPT_VARIANT)
                                previews.append({
                                    "log": rel_log, "source": source, "signal_id": target["id"],
                                    "log_type": log_type, "src_ip": target["src_ip"],
                                    "attack": target["attack"], "events": target["events"],
                                    "stats": target["stats"], "correlation": target["correlation"],
                                    "model_input": target["model_input"],
                                    "logsource": target["logsource"],
                                    "template_detection": detection,
                                    "system_prompt": system_prompt, "user_prompt": user_prompt,
                                })
                            elif source == "llm":
                                entry["rules"] = _weblog_llm_rules(generator, target, req.n_rules)
                            else:
                                entry["rules"] = [_weblog_template_rule(generator, target, detection, facts)]
                        except Exception as exc:  # one target must not fail the whole case
                            log.exception("Weblog generation failed for %s (%s)", target["id"], source)
                            if source == "template" and not req.dry_run:
                                # The template rule does not need the model: build it without.
                                entry["rules"] = [_weblog_template_rule(None, target, detection, facts)]
                                entry["rules"][0]["llm_notes"].insert(0, f"{type(exc).__name__}: {exc}")
                            else:
                                entry["error"] = f"{type(exc).__name__}: {exc}"
                        seen[key] = {**entry, "_log": rel_log}
                        regenerated[target_key] = entry
                    if entry["error"]:
                        failed += 1
                    rules_count += len(entry["rules"])
                    valid_count += sum(1 for r in entry["rules"] if r.get("valid"))
                    entries.append(entry)

                if not entries:  # 'template': no target of this log type has a template
                    continue
                if not req.dry_run:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    output_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
                total_rules += rules_count
                files.append(WeblogFileResult(
                    input=rel_log,
                    source=WEBLOG_OUTPUT_FOLDERS[source],
                    log_type=log_type,
                    output=output_path.relative_to(case_dir).as_posix(),
                    events=(weblog_dir / f"{stem}_{log_type}_events.jsonl").relative_to(case_dir).as_posix(),
                    events_parsed=sum(1 for e in events if e["log_type"] == log_type),
                    signals_found=found,
                    signals_sent=sent,
                    rules_generated=rules_count,
                    valid_rules=valid_count,
                    failed=failed,
                ))

    return WeblogGenerateResponse(case_name=case_dir.name, files=files, skipped=skipped,
                                  total_rules=total_rules,
                                  previews=previews if req.dry_run else None)


@app.get("/retrieve")
async def retrieve(
    q: str = Query(..., min_length=1, description="Query text (technique ID or description)"),
    n_results: int = Query(default=5, ge=1, le=20),
) -> dict:
    """Query the knowledge base and return raw retrieval results (for debugging)."""
    if not q.strip():
        raise HTTPException(status_code=422, detail="Query cannot be empty or whitespace.")
    try:
        retriever = SigmaGenRetriever()
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    result = retriever.retrieve(q, n_results=n_results)

    return {
        "query": result.query,
        "query_type": result.query_type,
        "techniques": [
            {
                "technique_id": rt.technique.technique_id,
                "name": rt.technique.name,
                "tactics": rt.technique.tactics,
                "score": round(rt.score, 4),
            }
            for rt in result.techniques
        ],
        "sigma_rules": [
            {
                "rule_id": rr.rule.rule_id,
                "title": rr.rule.title,
                "level": rr.rule.level,
                "score": round(rr.score, 4),
            }
            for rr in result.sigma_rules
        ],
    }

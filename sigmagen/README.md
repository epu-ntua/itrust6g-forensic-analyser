<p align="center">
  <h1 align="center">SigmaGen</h1>
  <p align="center">
    <strong>Generate production-ready Sigma detection rules from MITRE ATT&CK technique IDs or raw attack telemetry — powered by RAG.</strong>
  </p>
  <p align="center">
    <a href="#quickstart">Quickstart</a> &bull;
    <a href="#how-it-works">How It Works</a> &bull;
    <a href="#cli-reference">CLI Reference</a> &bull;
    <a href="#rest-api">REST API</a> &bull;
    <a href="#contributing">Contributing</a>
  </p>
</p>

---

## The Problem

CISA and every major threat intel framework agree: the #1 gap in enterprise security is the time between a new technique appearing in the wild and a detection rule landing in your SIEM. Most SOC teams don't have enough detection engineers. Writing a high-quality Sigma rule from scratch — with the right logsource, field mappings, false positive filters, and ATT&CK tags — takes 30-60 minutes per technique.

## The Solution

SigmaGen closes this gap. Give it a technique ID or describe the attack behavior, and it generates deployable Sigma YAML in seconds:

```bash
$ sigmagen generate --technique T1059.001
```

```
──────────────────── SigmaGen Rule Generation ────────────────────
Retrieving context from knowledge base...
  Retrieved 5 techniques, 5 existing rules
Generating rules via anthropic...
  LLM returned 3 rule(s)
──────────────────────── Rule 1 ────────────────────────────────
  title: Suspicious PowerShell Encoded Command Execution
  id: 7f3a2c1e-84b6-4d9f-a031-5e8c7b2f9d14
  status: experimental
  logsource:
    category: process_creation
    product: windows
  detection:
    selection_image:
      Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    selection_encoded:
      CommandLine|contains:
        - ' -EncodedCommand '
        - ' -enc '
        - ' -EC '
    filter_known_tools:
      ParentImage|endswith: '\msiexec.exe'
    condition: selection_image and selection_encoded
              and not filter_known_tools
  level: medium

  Validation: PASSED

──────────────────────── Summary ───────────────────────────────
  3 rules generated  |  3 passed  |  0 failed
  Output: output/
    v suspicious_powershell_encoded_command_execution.yml   [medium]
    v powershell_suspicious_download_cradle_execution.yml   [high]
    v powershell_amsi_bypass_attempt_detected.yml           [high]
```

Every generated rule includes specific detection logic with field-value conditions, false positive filters, ATT&CK tags, and logsource mappings — not generic templates.

---

## How It Works

SigmaGen is **not** a wrapper around "write me a Sigma rule." It's a RAG pipeline that retrieves real ATT&CK detection guidance and existing Sigma rules from a local vector store, then uses that context to ground the LLM's output in production patterns.

```
          User Input                    Knowledge Base
     (T1059.001 or text)            ┌──────────────────┐
              │                     │  ATT&CK (691)    │
              ▼                     │  Sigma  (3110)   │
     ┌────────────────┐             └────────┬─────────┘
     │   Retriever    │◄────────────────────┘
     │  (ChromaDB)    │   cosine similarity
     └───────┬────────┘   + metadata filter
             │
             ▼
     ┌────────────────┐
     │ Prompt Builder │  packs ATT&CK context
     │                │  + 3 best Sigma examples
     └───────┬────────┘
             │
             ▼
     ┌────────────────┐
     │  Claude / GPT  │  generates 1-3 rules
     └───────┬────────┘
             │
             ▼
     ┌────────────────┐
     │   Validator    │  schema + field checks
     └───────┬────────┘
             │
             ▼
       .yml files in output/
```

**Ingestion** — The ATT&CK STIX bundle (690+ techniques with detection guidance, data sources, tactics) and SigmaHQ's stable rules (3100+ community rules) are parsed and embedded into ChromaDB using `all-MiniLM-L6-v2`.

**Retrieval** — Technique IDs hit an exact metadata filter first, then semantic similarity for related context. Free-text queries use pure semantic search across both collections. Results are deduplicated and ranked.

**Generation** — The prompt includes the ATT&CK technique's detection guidance, data sources, and platforms, plus up to 3 existing Sigma rules as structural examples. *(As implemented, ChromaDB stores only metadata, so the prompt gets technique ID/name/tactics/platforms and the example rules' title/level/logsource/techniques, not detection text or YAML. For forensic cases the default is now the model's own short training format without retrieval. See [Under the hood](#under-the-hood-from-a-forensic-case-to-sigma-rules).)* The system prompt enforces specific detection conditions — no `selection: *` or match-all patterns.

**Validation** — Every rule is checked for required fields, valid levels/statuses, UUID format, logsource structure, detection logic (must have named selections + condition), and ATT&CK tags.

---

## Quickstart

### Install

```bash
git clone https://github.com/sigmagen-project/sigmagen.git
cd sigmagen
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

### Setup

The setup wizard handles everything:

```bash
$ sigmagen init
```

```
╭─ SigmaGen Setup Wizard ─╮
╰────────────────────────╯

Step 1/3  Checking API key...
  v ANTHROPIC_API_KEY is set (provider: anthropic)

Step 2/3  Checking knowledge base...
  v ATT&CK techniques: 691
  v Sigma rules: 3110
  Knowledge base is ready.

Step 3/3  Verifying setup...
  v Everything looks good!

╭─ Next steps ──────────────────────────────────────────╮
│ Ready to generate.                                    │
│                                                       │
│   sigmagen generate --technique T1059.001               │
│   sigmagen generate --description "certutil download"   │
╰───────────────────────────────────────────────────────╯
```

Or manually:

```bash
cp .env.example .env          # add your ANTHROPIC_API_KEY or OPENAI_API_KEY
sigmagen ingest all              # one-time, ~5 min
```

### Generate

Three ways to generate rules:

```bash
# By technique ID (supports tab completion)
sigmagen generate --technique T1059.001

# By description
sigmagen generate --description "attacker used certutil to download a payload"

# Interactive — just run it, get prompted
sigmagen generate
```

```
  Input type (technique, description, telemetry): technique
  Technique ID (e.g. T1059.001): T1059.001
  How many rules? (1-5) [1]: 3
```

### Search the Knowledge Base

Query what ATT&CK techniques and existing Sigma rules match your input:

```bash
$ sigmagen retrieve --query "credential dumping lsass"
```

```
             ATT&CK Techniques
┌───────────┬───────────────────────┬───────────────────┬───────┐
│ ID        │ Name                  │ Tactics           │ Score │
├───────────┼───────────────────────┼───────────────────┼───────┤
│ T1003.001 │ LSASS Memory          │ credential-access │ 0.631 │
│ T1003.004 │ LSA Secrets           │ credential-access │ 0.607 │
│ T1547.008 │ LSASS Driver          │ persistence       │ 0.540 │
│ T1003     │ OS Credential Dumping │ credential-access │ 0.512 │
│ T1110.004 │ Credential Stuffing   │ credential-access │ 0.480 │
└───────────┴───────────────────────┴───────────────────┴───────┘
                 Sigma Rules
┌─────────────────────────────────────┬──────────┬───────────┬───────┐
│ Title                               │ Level    │ Technique │ Score │
├─────────────────────────────────────┼──────────┼───────────┼───────┤
│ Credential Dumping Via LSASS        │ medium   │ T1003.001 │ 0.787 │
│ LSASS Process Clone                 │ critical │ T1003     │ 0.765 │
│ Credential Dumping By Python Tool   │ high     │ T1003.001 │ 0.763 │
│ LSASS SilentProcessExit Technique   │ critical │ T1003.001 │ 0.741 │
│ Password Dumper Activity on LSASS   │ high     │ T1003.001 │ 0.739 │
└─────────────────────────────────────┴──────────┴───────────┴───────┘
```

### Validate

```bash
$ sigmagen validate output/suspicious_powershell_encoded_command.yml
```

```
──── Validating suspicious_powershell_encoded_command.yml ────
Validation PASSED
```

### Status Dashboard

```bash
$ sigmagen status
```

```
SigmaGen v0.1.0
───────────────────────────────────────────────────────
Knowledge Base     Documents  Status
attack_techniques        691  v Ready
sigma_rules             3110  v Ready

LLM Provider     anthropic
API Key          v Set
Model            claude-sonnet-4-6
Embedding Model  all-MiniLM-L6-v2
───────────────────────────────────────────────────────
Ready to generate. Run: sigmagen generate --technique T1059.001
```

### Error Handling

Invalid inputs are caught early with clear guidance:

```
$ sigmagen generate --technique fdsb
x 'fdsb' is not a valid ATT&CK technique ID.
  Expected format: T1059 or T1059.001

$ sigmagen generate --technique T1059.001   # before running ingest
x Knowledge base is not ready.
  - attack_techniques collection is empty
  Run: sigmagen ingest all

$ sigmagen generate                          # without an API key
x No API key found.
  Add ANTHROPIC_API_KEY to your .env file.
  Run: cp .env.example .env
```

---

## CLI Reference

```
sigmagen
├── init             First-run setup wizard
├── ingest
│   ├── attack       Download and embed ATT&CK techniques  [--force]
│   ├── sigma        Clone and embed Sigma rules           [--force] [--full-corpus]
│   └── all          Both                                  [--force] [--full-corpus]
├── generate         Generate Sigma rules via RAG + LLM
│   ├── -t T1059.001       by technique ID (tab-completable)
│   ├── -d "description"   by free text
│   ├── -T ./log.xml       by telemetry file
│   ├── -o ./output        output directory
│   ├── -n 3               number of rules (1-5)
│   ├── -p local           override LLM provider (anthropic|openai|local)
│   └── -m <hf-id|path>    override the local model for this run
├── retrieve         Search the knowledge base             -q "query" [-n 5]
├── validate         Validate a Sigma YAML file            <path>
├── status           Dashboard: collections + config
├── serve            Start REST API server                 [--host] [--port]
└── setup-shell      Enable tab completion                 [bash|zsh|fish|powershell]
```

---

## REST API

Start with `sigmagen serve`. Swagger docs at `http://localhost:8000/docs`.

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/generate` | Generate Sigma rules |
| `POST` | `/generate/case` | Generate Sigma rules for every correlator indicator in a forensic case |
| `GET` | `/retrieve?q=...` | Search the knowledge base |
| `GET` | `/status` | Collection stats + config |
| `GET` | `/health` | Health check |

```bash
curl -X POST http://localhost:8000/generate \
  -H "Content-Type: application/json" \
  -d '{"technique_id": "T1059.001", "n_rules": 2}'
```

### `POST /generate/case`

Synchronous: the call returns once every rule for the case has been generated. With the local model that can take minutes, so give the client a long read timeout.

- **Body:** `{"case_name": "Case_test_20261009_110732", "n_rules": 1, "inputs": [{"bundle": "output/correlator/….json", "dpi": "output/dpi/…/dpi_events.json"}], "prompt_variant": "v0", "dry_run": false}`.
  - `case_name` is a folder name directly under `SIGMAGEN_CASES_DIR`, not a path.
  - `n_rules` is 1–5 per indicator.
  - `inputs` is optional: the correlator bundles to read, as paths relative to the case folder. Each item is either `{"bundle", "dpi"}` (the DPI JSONL the bundle was correlated with, which `v0` needs) or a plain bundle path. The backend sends the pairs recorded in its case JSON. Without `inputs`, every `output/correlator/*.json` is read, with no DPI.
  - `prompt_variant` is optional (default: `SIGMAGEN_PROMPT_VARIANT`). See [Prompt variants](#prompt-variants).
  - With `dry_run: true`, nothing is generated or written. The response's `previews` list, for each indicator that would be sent, its `model_input`, `input_source`, the exact `system_prompt` / `user_prompt` and `prompt_tokens` (local provider only).
- **Reads:** the `inputs` bundles, or `{case}/output/correlator/*.json` (STIX bundles from the backend correlator). For each `indicator` it builds the **model input** for the prompt variant: the indicator's `description` for `full`, the DPI attack type for `v0`. Indicators with the same model input are generated once; repeats point to the first one with `duplicate_of`. Indicators without an input for the variant are kept with `skipped`.
- **Writes:** `{case}/output/sigma/{bundle_stem}_sigma.json`, one per bundle, including bundles with no indicators (which get `[]`). Each entry is `{indicator_id, src_ip, description, prompt_variant, model_input, input_source, attack_techniques, rules: [{yaml, title, level, technique_ids, valid, validation_errors, model_yaml, header_fields}], technique_ids, error}`. `yaml` is the rule after the [header step](#header-fields-set-in-code); `model_yaml` is what the model wrote. An indicator that fails is kept with its `error`, and the remaining indicators still run.
- **Returns:** `{case_name, prompt_variant, files: [{input, output, indicators_found, indicators_sent, indicators_skipped, rules_generated, valid_rules, failed}], total_rules, previews}`, with paths relative to the case folder. `previews` is set for `dry_run` only.
- **Errors:**
  - `422` for an invalid `case_name` (empty, `..`, or containing `/` or `\`), or an `inputs` path that isn't a file inside the case folder;
  - `404` if the case folder doesn't exist.
- `case_info.json` is never touched; the backend records the result there.

```bash
curl -X POST http://localhost:8000/generate/case \
  -H "Content-Type: application/json" \
  -d '{"case_name": "Case_test_20261009_110732"}'
```

### `POST /generate/weblog`

Rules from a case's **Frigate logs**. Synchronous, like `/generate/case`. Code: the parsers in `sigmagen/logs/` (one per program, spec in [`docs/frigate_parsers.md`](docs/frigate_parsers.md)), the targets in `sigmagen/logs/targets.py`, the LLM rule checks and repairs in `api/weblog.py`, the template rules in `api/templates.py`.

- **Body:** `{"case_name": "Case_test_…", "logs": ["extra_files/sqli-logs.txt", "siem/frigate.json"], "inputs": [{"bundle": "output/correlator/….json", "dpi": "output/dpi/…/dpi_events.json"}], "n_rules": 1, "sources": ["llm", "template"], "dry_run": false}`. `logs` are paths relative to the case folder: the container log as text, or SIEM rows (a JSON array of `{_time, _raw, …}`). `inputs` are the correlator bundles (with their DPI file) whose indicators give the attacks, as for `/generate/case`; omitted, every `output/correlator/*.json` without DPI. `sources`: `llm` (the model writes the rule) and / or `template` (the detection is built in code).
- **Events:** each line goes to the parser of its program (nginx access, nginx error, Frigate app, go2rtc, s6) and becomes one flat JSON event; one file per log type, `{case}/output/weblog/{stem}_{log_type}_events.jsonl` (`{stem}` = folder + file name, e.g. `extra_files_sqli-logs`). nginx access uses the Sigma webserver names (`c-ip` = first X-Forwarded-For address, else the remote address, `cs-method`, `c-uri`, `cs-uri-stem`, `cs-uri-query` URL-decoded, `sc-status`, `cs-user-agent`, …); every event has `timestamp`, `log_type`, `source: frigate` and `_raw`. The parsers only parse (no detection logic). The rules use these names, so evaluate them against these files. Fields per log type, their ECS names (`logs/fields.py`) and the line patterns: `docs/frigate_parsers.md`.
- **Targets** (`build_targets`): for each correlator indicator, its DPI attack name, technique and attacker IP; `SOURCES_BY_ATTACK` gives the log types the attack shows up in (brute force: `nginx_access`, `frigate_app`; port scan: `nginx_access`; SQL injection: `nginx_access`, `frigate_app`). One target per indicator and log type, with that log type's events of the attack: those of the attacker IP for nginx (`IP_LOG_TYPES`), else those in the attack window (the IP's DPI events ± 5 minutes). Per target, statistics of `PROMPT_FIELDS` (the 3 most frequent values with counts; digits ignored when grouping long fields; query parameters every event has named once) and, for the attacks in `CORRELATION_BY_ATTACK`, the most events / distinct URIs of one client within 5 minutes.
- **Model input** (card prompt, as `v0`): one paragraph of at most 600 characters, e.g. `Port Scan (T1046 Network Service Discovery) against Frigate, in the Frigate nginx access log (logsource category webserver, product frigate). Fields cs-method, … Observed in 50 events, cs-method GET (25) and 6 other values; … Correlate with value_count of c-uri grouped by c-ip within 5m, observed at most 23 distinct values.` It has no attacker IP and no `": "` (the model copies the input into the description, where `": "` breaks the YAML). The model writes single-event rules only; it ignores the correlation sentence, and correlation rules are not built (`FRIGATE_PARSERS_PLAN.md`, Phase 4 notes).
- **Rule checks (`llm`):** `constrain_llm_rule` sets the logsource to the log type's, renames field names the model uses for ours (`FIELD_ALIASES`, e.g. `c-useragent` → `cs-user-agent`, `cs-uri-path` → `cs-uri-stem`) and marks a rule with any other field invalid (`field 'Image' is not in the Frigate nginx_access events`). Mechanical repairs, without looking at the events (catalogue #19, #22): a keyword string that is a condition on one of our fields becomes a field item (a list of them is an OR, as Sigma reads a list); `|all` on fewer than two values is dropped; a rule whose YAML does not parse is parsed again after `repair_rule_text` rewrites SQL-like items (`- 'cs-method' = 'GET'`). Changes are listed in `header_fields`; the model's own text stays in `model_yaml`.
- **Template rules (`template`, `api/templates.py`):** `template_detection` builds the detection from `ANCHORS`, per attack and log type a generic list, of which only what is seen in the target's events goes in: brute force `LOGIN_PATH_RE` + `FAILURE_STATUSES`; SQL injection `SQL_TOKENS` and the both-quote-kinds probe in the varying query part; port scan `SCANNER_AGENTS`, `UNCOMMON_METHODS` (OPTIONS left out), `PROBE_PATHS`, `NOT_SERVED_SUFFIXES` (per product); app log the most frequent error line. One model rule for the same model input gives the text fields, each kept when sensible (`llm_text_fields`: on-topic title, description, a Sigma level, a short falsepositives list), else `DEFAULTS`. The description ends with the facts the detection rests on. Per rule: `field_sources` (`llm` / `code` per field) and `llm_notes`; per entry `template_facts`. A target without an observed anchor is listed in `skipped`; the rule is built without the model if it fails.
- **Writes** `output/sigma/frigate_llm/{stem}_{log_type}_sigma.json` and `output/sigma/frigate_template/{stem}_{log_type}_sigma.json`, the same entry format as `/generate/case`, one entry per target: `indicator_id` is `null`, `signal_id` is `<indicator_id>#<log_type>`; `source_indicator_id`, `src_ip`, `attack`, `log_type`, `events_matched`, `attack_window`, `stats`, `correlation`, `model_input` and `rule_source` are added. A target with the same model input (`llm`) or the same detection (`template`) as an earlier one gets `duplicate_of`.
- **Returns:** `{case_name, files: [{input, source, log_type, output, events, events_parsed, signals_found, signals_sent, rules_generated, valid_rules, failed}], skipped, total_rules, previews}` (`signals_*` count targets). `skipped` lists, with the reason, a log without any Frigate line, a case without a bundle or a bundle without indicators, an attack not in `SOURCES_BY_ATTACK`, and a log type without events of the attack. `dry_run` returns `previews` (statistics, model input and prompts) and writes nothing.
- **Retry:** with `signal_keys` (`["<log>#<indicator_id>#<log_type>", ...]`) only those targets are generated again; the others keep their entries from the existing output file, and a duplicate of a regenerated target takes its new rules. `signals_sent` and `failed` then count that call only; the rule counts are the whole file's. `/generate/case` takes `indicator_ids` the same way.
- **Errors:** as `/generate/case` (422 for bad names or paths, 404 for a missing case).

### Header fields set in code

Every generated rule that parses as YAML gets its header fields from code, not from the model (`set_header_fields` in `generation/generator.py`), for all prompt variants and for `/generate` too:
- `id`: a new UUID;
- `date`: today (YYYY-MM-DD);
- `author: SigmaGen` and `status: experimental` (`HEADER_AUTHOR`, `HEADER_STATUS` in `config.py`);
- `references` and `modified` are removed (`HEADER_DROP_FIELDS`), because the model invents them: real SigmaHQ author names, old dates, made-up URLs;
- **case rules only:** the model's `attack.*` tags are replaced by the indicator's mapped tactic and technique (`ATTACK_TECHNIQUES` in `api/case_input.py`, e.g. `attack.impact`, `attack.t1499.003`), and other tags are kept. Rules from `/generate`, and attacks not in the table, keep the model's tags.

The rule is then validated. Detection logic, logsource and the other fields are left as the model wrote them. The rule is re-written as YAML, so comments and quoting style may change. The original is kept in `model_yaml`, and `header_fields` lists what changed.

### Prompt variants

`/generate` and `/generate/case` take `prompt_variant`; the default is `SIGMAGEN_PROMPT_VARIANT` (**`v1`**, since 2026-10-11: 78% valid rules in tests, against 98% for `v0` and 0% for `full`, but the rules carry the observed behaviour and port).

| Variant | System prompt | User prompt | Model input from a case | Calls |
|---|---|---|---|---|
| `full` | `SYSTEM_PROMPT` (the original, about 700 tokens: every field, Windows examples) | `build_generation_prompt`: the request + top 3 ATT&CK techniques + top 3 Sigma rules (RAG) + "Generate 1-3 rules" | The indicator's `description` (the correlator's forensic report) | 1 per input; the model may return several rules |
| `v0` | `CARD_SYSTEM_PROMPT`: the model card's sentence, word for word | `Write a Sigma rule that detects: <input>`, with no retrieval | The DPI `attack_type` of the indicator's IP in its paired DPI file, without the `DPI: ` prefix (e.g. `Slowloris Header Exhaustion`). Fallback: the `via DPI: …` activity in the indicator's `name`. Otherwise the indicator is skipped. | `n_rules` calls of one rule each |
| `v1` | Same as `v0` | Same as `v0` | The `v0` text plus one sentence of the observed network behaviour and port, from the DPI evidence of the indicator's IP, built by a template per analyzer (`V1_TEMPLATES` in `api/case_input.py`), e.g. `Slowloris Header Exhaustion: connections to TCP port 6379 held open for about 308 seconds while sending partial request headers that never end with the blank-line terminator`. Missing or odd DPI fields only drop their part of the sentence; an attack without a template, or without usable evidence, keeps the `v0` text and `input_source` says why. Ports above 32767 (client side) are ignored, and the text is capped at 300 characters. | Same as `v0` |
| `v2` | Same as `v0` | Same as `v0` | The `v0` text plus the attack's ATT&CK technique from the fixed table `ATTACK_TECHNIQUES` (`api/case_input.py`), e.g. `Slowloris Header Exhaustion (MITRE ATT&CK T1499.003 Application Exhaustion Flood)`. An attack missing from the table keeps the `v0` text. | Same as `v0` |

`v0` is the local model's own training format (e12ex2/Qwen3-1.7B-SigmaRL, seq 512). Model inputs are deduplicated, so in `v0` a case gets one generation per attack type.

**Running the comparison yourself (Swagger at `/docs`):**
1. Pick a case that has correlator indicators, e.g. one created with `dpi_attacks=slowloris,port_scan`.
2. Get its `inputs` pairs from the backend's `case_info.json → correlator_output` (bundle path, plus the `…/dpi_events.json` in its `inputs`). Or skip this and use the backend endpoint in step 4, which builds them for you.
3. `POST /generate/case` with `"prompt_variant": "v0", "dry_run": true` to see exactly what the model will receive.
4. Run it, either through SigmaGen `POST /generate/case` (without `dry_run`), or through the backend `POST /data-proc/run_sigmagen?origin=test&selection=specific&timestamp=…&prompt_variant=v0`, which also records the result in `case_info.json`.
5. Compare against `full` by running again with `"prompt_variant": "full"`. Each run overwrites `output/sigma/`, so copy the previous results aside first.
6. Quick single test: `POST /generate` with `{"telemetry": "Slowloris Header Exhaustion", "prompt_variant": "v0"}`. With `/generate`, `v0`, `v1` and `v2` all send the `telemetry` text as given, so for `v2` paste the text with its technique.

The technique table is hand-made because SigmaGen's retrieval maps most of our attack names to unrelated techniques (e.g. `Slowloris Header Exhaustion` → T1678 Delay Execution, `Slow Read Window Exhaustion` → T1055.012 Process Hollowing).

---

## Under the hood: from a forensic case to Sigma rules

This section describes, step by step, what the current implementation does when the forensic backend asks SigmaGen for rules: which data goes in, what the model actually sees, and what comes out. File and function names are given so each step can be followed in the code.

### 1. The parts and where they run

```
 forensic backend (fastapi container)                    SigmaGen (sigmagen container)
 ───────────────────────────────────                     ─────────────────────────────
 case_pipeline.py  stage "sigmagen"                      sigmagen/api/app.py        POST /generate/case
   └─ run_sigmagen_for_case.py ── HTTP POST ───────────►   ├─ api/case_input.py     model input per indicator
        (case name + file paths only)                       ├─ generation/generator.py
                                                            │    ├─ retrieval/retriever.py  (ChromaDB, "full" only)
                                                            │    ├─ generation/prompts.py   (prompt texts)
                                                            │    ├─ LocalProvider / OllamaProvider  (Qwen3-1.7B-SigmaRL)
                                                            │    └─ validation/validator.py
                    shared volume  DataProcessing  ◄────────┘  reads the case files, writes output/sigma/
```

| Thing | Where it lives |
|---|---|
| Case folders | The backend's `DataProcessing` volume. The backend sees it at `/app/DataProcessing`, SigmaGen at `SIGMAGEN_CASES_DIR` (`/data/cases`). In compose it's the `./DataProcessing` bind mount; in k8s the RWX PVC `data-processing`. |
| LLM | **Prod (k8s):** the shared Ollama through the AI router (`LLM_PROVIDER=ollama`, `OLLAMA_URL=https://router.ai.pdmfc.com/v1`, `OLLAMA_MODEL=qwen3-1.7b-sigmarl`, key `OLLAMA_API_KEY`), loaded there from `models/gguf/Qwen3-1.7B-SigmaRL-Q8_0.gguf` + `Modelfile`; the pod has no model files. **Local (compose):** in-process (`LLM_PROVIDER=local`) from `LOCAL_MODEL_DIR` (`/models/Qwen3-1.7B-SigmaRL`), fetched once by `scripts/get_model.py` (Hugging Face, pinned revision) into `./sigmagen/models`. Not in the image. See [`../MODEL_DOWNLOAD.md`](../MODEL_DOWNLOAD.md). |
| Knowledge base | ChromaDB in `SIGMAGEN_DATA_DIR/chroma` (`/app/data/chroma`), **baked into the image** (`COPY data/chroma`). 697 ATT&CK techniques and 3,137 SigmaHQ rules in the current build. |
| Embedding model | `all-MiniLM-L6-v2`, baked into the image. Used only by retrieval. |
| `case_info.json` | Read and written **only by the backend**. SigmaGen never touches it, so the case schema stays in one place. |

Only the case name and case-relative paths travel over HTTP; no evidence is sent in the request. Both containers read the same files.

### 2. What the backend sends (`run_sigmagen_for_case.py`)

The backend's runner resolves its inputs from `case_info.json` (see the `INPUTS` blocks at the top of the file):
- `INPUTS = (("correlator_output", None),)`: the correlator's STIX bundles.
- `DPI_INPUTS = (("dpi_output", "jsonl_path"),)`: the DPI events (JSONL). Each bundle is paired with **the one DPI file it was correlated with**, taken from the bundle's `correlator_output[…].inputs`.

It then checks `GET /health` (5s timeout), and sends one synchronous request (read timeout `SIGMAGEN_TIMEOUT`, default 7,200s):

```json
POST /generate/case
{
  "case_name": "Case_test_20261010_190421",
  "n_rules": 1,
  "prompt_variant": null,
  "inputs": [
    {"bundle": "output/correlator/eve.attacks__capture-bruteforce_slowloris_correlation.json",
     "dpi":    "output/dpi/capture-bruteforce_slowloris/dpi_events.json"},
    {"bundle": "output/correlator/eve.attacks__capture-bruteforce_port_scan_correlation.json",
     "dpi":    "output/dpi/capture-bruteforce_port_scan/dpi_events.json"}
  ]
}
```
`prompt_variant` is the backend's `SIGMAGEN_PROMPT_VARIANT` env var or the `prompt_variant` query parameter of `/data-proc/run_sigmagen`. `null` means SigmaGen's default (`v1`). With no correlator output in the case, the runner doesn't call SigmaGen at all, and the stage is marked "no input".

### 3. Reading the case (`app.py::generate_case`)

1. **Case folder:** `_resolve_case_dir` maps `case_name` to `CASES_DIR/<name>`. It must be a single folder name directly under `CASES_DIR` (422 otherwise), and it must exist (404).
2. **Input files:** `_resolve_case_inputs` resolves each `bundle` / `dpi` path. A path that isn't a file **inside** the case folder returns 422, so `../` can't escape. Without `inputs`, every `output/correlator/*.json` is used, with no DPI.
3. **Per bundle:** the JSON is loaded (an unreadable bundle is skipped with a warning). The objects with `type == "indicator"` are the units of work. The paired DPI file is read line by line with `read_dpi_events`: each line is a JSON object, and blank or broken lines are skipped.

An indicator from the correlator looks like this:
```json
{"type": "indicator",
 "name": "Forensic Trace: Weaponized Payload Confirmed via DPI: Slowloris Header Exhaustion",
 "description": "AUTONOMOUS FORENSIC RECONSTRUCTION:\n- Attacker IP: 10.244.78.165\n- Process Graph (DFG Edges): …\n- Telemetry Penetration: 2/3 Layers (Suricata, DPI)\n- Total Trace Events: …\n- Raw Artifacts Sample:\n  > …",
 "pattern": "[ipv4-addr:value = '10.244.78.165']", …}
```
and a DPI event (one JSONL line) like this:
```json
{"src_ip": "10.244.78.165", "dest_port": 6379, "attack_type": "DPI: Slowloris Header Exhaustion",
 "confidence": "High", "dpi_evidence": {"partial_header_packets": 163, "connection_duration_seconds": 307.8,
 "missing_terminator": true, "sample_partial_header": "…"}, "source_pcap": "capture-bruteforce.pcap"}
```

### 4. Building the model input (`api/case_input.py`)

For each indicator:
1. **IP:** `indicator_src_ip` reads it from the `pattern`.
2. **Attack name(s):** `attack_names` takes the distinct `attack_type`s of the DPI events with `src_ip` equal to that IP, without the `DPI: ` prefix. If there are none, it falls back to the `via DPI: <attack>` part of the indicator's `name`.
3. **ATT&CK technique(s):** `techniques_for` looks the names up in the fixed table `ATTACK_TECHNIQUES`:

   | Attack | Technique | Tactic |
   |---|---|---|
   | Slowloris Header Exhaustion, R.U.D.Y. Payload Exhaustion, Slow Read Window Exhaustion | T1499.003 | impact |
   | Port Scan | T1046 | discovery |
   | Brute Force Authentication | T1110 | credential-access |
   | SQL Injection Payload | T1190 | initial-access |

   This table is hand-made on purpose: SigmaGen's own retrieval maps most of these names to unrelated techniques (e.g. "Slowloris" → T1678 Delay Execution).
4. **Model input text,** depending on the prompt variant (`model_input`):

| Variant | Text given to the model (example from the test case) | Source |
|---|---|---|
| `full` | The indicator's whole `description` (the forensic report above) | `description` |
| `v0` | `Slowloris Header Exhaustion` | DPI attack name |
| `v1` (default) | `Slowloris Header Exhaustion, with connections to TCP port 6379 held open for about 308 seconds while sending partial request headers that never end with the blank-line terminator, as seen in web server or proxy logs` | DPI attack name + `dpi_evidence` via a template per analyzer (`V1_TEMPLATES`) + a logsource hint (`V1_LOGSOURCE_HINTS`) |
| `v2` | `Slowloris Header Exhaustion (MITRE ATT&CK T1499.003 Application Exhaustion Flood)` | DPI attack name + `ATTACK_TECHNIQUES` |

`v1` is built defensively, so odd DPI data never fails an indicator:
- a missing, zero or non-numeric field only drops its part of the sentence;
- ports above 32767 are treated as the client side and ignored;
- SQLi payload snippets are cleaned and shortened;
- `: ` is removed, because the model copies the text into `description:` unquoted;
- the text is capped at 300 characters;
- if a template fails or has nothing to say, the indicator gets the `v0` text and `input_source` records why.

5. **No input:** the indicator is recorded with `skipped` and not sent.
6. **Deduplication:** indicators with the **same model input** are generated once. The others copy the result and get `duplicate_of: <first indicator id>`. With `v0`, that means one generation per attack type per case (the test case's 5 indicators → 2 generations).
7. **`dry_run`:** stops here. The response's `previews` show, per unique input, the model input, its source, the exact system and user prompt, and `prompt_tokens`.

### 5. Building the prompt (`generator.py::build_prompt`, `prompts.py`)

**`v0` / `v1` / `v2`: the model card's training format.** No retrieval. The model gets exactly:
```
system: You are a detection engineer. Given a threat description, output a single valid Sigma
        detection rule in YAML. Output only the YAML, no prose, no code fences.
user:   Write a Sigma rule that detects: <model input>
```
These are about 60–105 tokens, depending on the variant. `CARD_SYSTEM_PROMPT` and `build_card_prompt` are copied word for word from the model card of `e12ex2/Qwen3-1.7B-SigmaRL`, which was fine-tuned on 3,116 `(description → rule)` pairs from SigmaHQ with 512-token sequences.

**`full`: the original RAG prompt.**
1. **Retrieval** (`SigmaGenRetriever.retrieve`):
   - If the input looks like a technique ID (`T1059.001`), it does an exact metadata lookup in `attack_techniques`, a similarity search for related techniques, and Sigma rules filtered by that technique ID plus similar ones.
   - Otherwise (our case) the first 1,000 characters of the input are embedded with `all-MiniLM-L6-v2`, and ChromaDB returns the 5 nearest techniques and the 5 nearest Sigma rules by cosine similarity (`score = 1 − distance`). That model only reads the first ~256 word pieces, which for a forensic report is mostly its boilerplate header.
2. **Prompt:**
   - **System:** `SYSTEM_PROMPT`, about 700 tokens: every required field explained, Windows logsource and detection examples, output rules.
   - **User:** `build_generation_prompt`: `## User Request` (the input), `## ATT&CK Technique Context` (top 3 techniques), `## Existing Sigma Rule Examples` (top 3 rules), and `## Instructions` ("Generate 1-3 Sigma detection rules … distinct detection angle …").
   - **What the context actually contains:** ChromaDB stores only metadata. `AttackTechnique.to_metadata()` keeps no detection text and `SigmaRule.to_metadata()` keeps no YAML, so:
     - each technique shows only its ID, name, tactics and platforms (the "Detection Guidance" lines are never filled);
     - each example rule shows only title, level, logsource and technique IDs (the "raw YAML" branch is never used).
   - A real `full` prompt is about 1,100–1,250 tokens.

### 6. Running the model (`LocalProvider` locally, `OllamaProvider` in prod)

The same model and settings run in one of two places, chosen by `LLM_PROVIDER`:
- **`local` (compose):** `LocalProvider` loads the weights in-process, as described below.
- **`ollama` (prod):** `OllamaProvider` sends each prompt to `POST {OLLAMA_URL}/api/chat` with `think: false` and the same sampling settings (`repeat_penalty`, `num_predict` and so on, mapped from the `LOCAL_*` values). Ollama renders the prompt with the `Modelfile`'s template, which matches `_render` below exactly. `count_prompt_tokens` returns `None`, so `dry_run` shows `prompt_tokens: null`. About 2.5 s per rule on a GPU; 95% valid on the V1 repeat test (see [`../MODEL_DOWNLOAD.md`](../MODEL_DOWNLOAD.md)).

For `local`:
- **Loading:** once per process, cached by model path (`_get_local_provider`), from `LOCAL_MODEL_DIR`. On a CPU (`LOCAL_DEVICE=cpu`) it runs in fp32, about 7 GiB of RAM. On a GPU (compose) it uses bf16/fp16. A lock allows one generation at a time per loaded model.
- **Prompt rendering** (`_render`): the model's own chat template with `enable_thinking=False`. Qwen3 otherwise starts its answer with a `<think>` block, which breaks YAML parsing.
- **Sampling** (`config.py`, env-overridable): `LOCAL_TEMPERATURE=0.7`, `LOCAL_TOP_P=0.8`, `LOCAL_TOP_K=20`, `LOCAL_REPETITION_PENALTY=1.1`, `LOCAL_MAX_NEW_TOKENS=1024`. Sampling means repeated runs give different rules.
- **Number of calls:**
  - `v0`/`v1`/`v2` call the model `n_rules` times, one rule per call.
  - `full` calls it once, and the model may return several rules separated by `---`.
- **Speed:** about 11–30s per rule on a GPU for `v0`, several times slower on a CPU.
- `anthropic` / `openai` providers (`LLM_PROVIDER`) take the same system and user prompt and use `GENERATION_TEMPERATURE=0.2` and `GENERATION_MAX_TOKENS=4096`.

### 7. From model text to a validated rule (`generator.py`)

For each response:
1. **Cleanup:**
   - `_strip_reasoning` drops any `<think>…</think>`, and an unclosed `<think>` from a cut-off answer;
   - `_strip_markdown_fences` drops a ```` ```yaml ```` wrapper.
2. **Split:** `_split_yaml_blocks` cuts the text on lines that are exactly `---`. Each block is one candidate rule.
3. **Parse:** `yaml.safe_load`. A parse error or a non-mapping makes the rule invalid, with the error text kept. No repair is attempted (see "Potential additions" in the project's change log).
4. **Header step** (`set_header_fields`), for every rule that parsed:
   - `id` = new UUID, `date` = today, `author: SigmaGen`, `status: experimental`;
   - `references` and `modified` removed;
   - for case rules with a mapped attack, the `attack.*` tags are replaced by the tactic and technique (e.g. `attack.impact`, `attack.t1499.003`).
   - The model's own text is kept in `model_yaml`, and `header_fields` lists what changed. The rule is then re-written as YAML, so comments and quoting style are lost.
5. **Technique IDs:** collected from the `attack.tNNNN[.NNN]` tags.
6. **Validation** (`validation/validator.py::validate_sigma_rule`). Errors make the rule invalid:
   - `title`, `description`, `logsource`, `detection` present; title and description non-empty strings;
   - `logsource` is a non-empty mapping with at least one of `category` / `product` / `service`;
   - `detection` is a mapping with a `condition` and at least one other (selection) key;
   - `level` (if present) is one of informational/low/medium/high/critical; `status` (if present) one of stable/test/experimental/deprecated/unsupported;
   - `tags` is a list; `id` is a UUID.

   Warnings only: no ATT&CK technique tag, no `falsepositives`.

   **"Valid" is this schema check.** It doesn't compile the rule with pySigma, and it doesn't judge whether the detection logic fits the logsource or the attack.

### 8. What is written and returned

**Output file:** one per bundle, at `output/sigma/<bundle stem>_sigma.json`, also for bundles with no indicators (`[]`). It's a list of entries, one per indicator:
```json
{
  "indicator_id": "indicator--…", "src_ip": "10.244.26.144",
  "description": "AUTONOMOUS FORENSIC RECONSTRUCTION: …",
  "prompt_variant": "v0", "model_input": "Port Scan", "input_source": "dpi_attack_type",
  "attack_techniques": ["T1046"],
  "rules": [{
     "yaml": "title: Port Scan - Linux\nid: …\nstatus: experimental\n…\ntags:\n- attack.discovery\n- attack.t1046\n…",
     "title": "Port Scan - Linux", "level": "medium", "technique_ids": ["T1046"],
     "valid": true, "validation_errors": [],
     "model_yaml": "<what the model wrote>", "header_fields": ["id", "date", "author", "status", "references", "modified", "tags"]
  }],
  "technique_ids": ["T1046"], "error": null
}
```
Repeats have `duplicate_of`, inputs without text have `skipped`, and a generation that raised has `error`. One indicator failing never stops the others.

**Response:** `{case_name, prompt_variant, files: [{input, output, indicators_found, indicators_sent, indicators_skipped, rules_generated, valid_rules, failed}], total_rules, previews}`.

**Back in the backend:**
- `run_sigmagen_for_case` checks the valid rules per indicator. It calls `/generate/case` again with `indicator_ids` set to the indicators without a valid rule, up to `SIGMAGEN_MAX_ATTEMPTS` calls in total (default 5). Every invalid rule of every attempt is copied to `output/rules_invalid/attempt_N/` with its errors as comments, for inspection only (not in `case_info.json`, read by no stage).
- It records each file of the last attempt in `case_info.json → sigmagen_output` (`inputs`, `prompt_variant`, the counts, `attempts` and `invalid_saved`).
- It fails the stage if SigmaGen was unreachable, rejected the request, failed on every indicator, or produced no valid rule in any attempt. In that last case the pipeline marks `publish_rules` as `skipped`.
- Otherwise the pipeline's last step (`publish_rules`) saves every valid, non-duplicate rule as `output/rules/<bundle>__ruleNN.yml`, and sends it to the `fa-rules` queue (every case origin). Invalid rules are never saved there or sent.

### 9. `/generate` (outside the case flow)

`POST /generate` runs the same generator on text you give it: `{"telemetry": "...", "prompt_variant": "v0"}` or `{"technique_id": "T1046"}`. The input is used **as given**. For `v1`/`v2` you paste the full text yourself, since there's no DPI pairing and no technique table. The header step still sets `id`/`date`/`author`/`status`, but it keeps the model's tags. Nothing is written to disk.

### 10. Measured behaviour (test case `Case_test_20261010_190421`, 20 samples per input)

| Variant | Valid (schema) | What the rules target |
|---|---|---|
| `full` | 0/5 | Windows PowerShell / process rules, often cut off in repetition loops |
| `v0` | 39/40 (98%) | Host telemetry: process creation and host network connections, Windows and Linux |
| **`v1`** (default) | **47/60 (78%)** | Mostly host `network_connection`. Network/web logsources in 5/47; the port is carried into the rule |
| `v2` | 33/40 (82%) | Host, almost only Windows |

Known limits of the current setup:
- **Rules target host telemetry.** Even when the input describes network behaviour, the model writes process or host-network-connection rules, rarely firewall/web/IDS ones, and uses process fields (`Image`, `CommandLine`) under any logsource.
- **Detection logic is often generic or wrong**, e.g. `Image|endswith: '\Slowloris'`. A schema-valid rule is not necessarily a useful one.
- The model is a v0.1 prototype (45.8% valid and compilable on its own test set, per its model card).
- In the `full` variant, retrieval matches surface words rather than attack semantics (§5), and the prompt contains only metadata, not example rules or detection guidance.

---

## Tech Stack

| Component | Technology | Why |
|-----------|-----------|-----|
| CLI | Click + Rich | Subcommands, tab completion, syntax-highlighted output |
| Vector store | ChromaDB (local, persistent) | No external database needed |
| Embeddings | sentence-transformers (`all-MiniLM-L6-v2`) | Local, no API key, fast |
| LLM | Anthropic Claude / OpenAI GPT / local HF model | Swappable via env var; `local` runs a Hugging Face model in-process, fully offline |
| API | FastAPI + Pydantic | Type-safe, auto-documented |
| Validation | Pure Python + optional sigma-cli | Zero external deps for core validation |

No LangChain. No LlamaIndex. The RAG pipeline is built directly on ChromaDB queries.

---

## Knowledge Bases

| Source | Documents | What's embedded |
|--------|-----------|-----------------|
| [MITRE ATT&CK Enterprise](https://github.com/mitre/cti) | 697 techniques (current build) | ID, name, tactics, platforms, data sources, detection guidance |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | 3137 rules (current build) | Title, description, logsource, detection logic, level, technique tags |

Both are downloaded and embedded locally during `sigmagen ingest all`. No data leaves your machine except the LLM call during generation — with `LLM_PROVIDER=local` even that stays on your machine (the model runs in-process); with `ollama` it goes to the configured Ollama server.

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `LLM_PROVIDER` | `anthropic` | `anthropic`, `openai`, `local` (in-process; compose sets it) or `ollama` (prod) |
| `ANTHROPIC_API_KEY` | — | Required if provider is anthropic |
| `ANTHROPIC_MODEL` | `claude-sonnet-4-6` | Claude model ID |
| `OPENAI_API_KEY` | — | Required if provider is openai |
| `OPENAI_MODEL` | `gpt-4o` | OpenAI model ID |
| `LOCAL_MODEL_DIR` / `LOCAL_MODEL` | `./models/Qwen3-1.7B-SigmaRL` / `e12ex2/Qwen3-1.7B-SigmaRL` | `local`: weights folder, else Hugging Face repo id |
| `LOCAL_DEVICE` | `auto` | `local`: `auto`, `cpu` or `cuda` |
| `LOCAL_TEMPERATURE`, `LOCAL_TOP_P`, `LOCAL_TOP_K`, `LOCAL_REPETITION_PENALTY`, `LOCAL_MAX_NEW_TOKENS` | `0.7`, `0.8`, `20`, `1.1`, `1024` | Sampling for `local` **and** `ollama` |
| `OLLAMA_URL` | — | `ollama`: server base URL: Ollama itself (e.g. `https://meta.pdmfc.com`) or an OpenAI-compatible router ending in `/v1` (prod: `https://router.ai.pdmfc.com/v1`) |
| `OLLAMA_API` | `auto` | `native` (Ollama `/api/chat`) or `openai` (`/chat/completions`); `auto` = `openai` when `OLLAMA_URL` ends in `/v1` |
| `OLLAMA_API_KEY` | — | Sent as `Authorization: Bearer <key>` (the router needs one) |
| `OLLAMA_MODEL` | — | `ollama`: model name on the server, e.g. `qwen3-1.7b-sigmarl` (prod, as the router lists it) |
| `OLLAMA_TIMEOUT` | `600` | `ollama`: read timeout per request (s) |
| `OLLAMA_KEEP_ALIVE` | — | `ollama`: how long the server keeps the model loaded, e.g. `30m` |
| `EMBEDDING_MODEL` | `all-MiniLM-L6-v2` | Local embedding model |
| `SIGMAGEN_DATA_DIR` | `./data` | Where ATT&CK JSON, Sigma repo, and ChromaDB live |
| `SIGMAGEN_CASES_DIR` | `/data/cases` | Forensic case folders (the backend's DataProcessing volume) read by `POST /generate/case` |
| `SIGMAGEN_PROMPT_VARIANT` | `v1` | Prompt variant used when a request names none: `full`, `v0`, `v1` or `v2` (see [Prompt variants](#prompt-variants)) |

---

## Contributing

```bash
git clone https://github.com/sigmagen-project/sigmagen.git
cd sigmagen
pip install -e ".[dev]"
pytest tests/ -v   # 38 tests, all passing
```

1. Fork the repo
2. Create a feature branch
3. Make sure tests pass
4. Submit a PR

---

## License

MIT

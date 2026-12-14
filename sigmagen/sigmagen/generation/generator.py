"""LLM-powered Sigma rule generation with provider abstraction."""
from __future__ import annotations

import re
import threading
import uuid
from datetime import datetime, timezone
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from rich.console import Console

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

from sigmagen.config import (
    ANTHROPIC_API_KEY,
    ANTHROPIC_MODEL,
    GENERATION_MAX_TOKENS,
    GENERATION_TEMPERATURE,
    LLM_PROVIDER,
    LOCAL_DEVICE,
    LOCAL_MAX_NEW_TOKENS,
    LOCAL_MODEL,
    LOCAL_MODEL_DIR,
    LOCAL_REPETITION_PENALTY,
    LOCAL_TEMPERATURE,
    LOCAL_TOP_K,
    LOCAL_TOP_P,
    OLLAMA_API,
    OLLAMA_API_KEY,
    OLLAMA_KEEP_ALIVE,
    OLLAMA_MODEL,
    OLLAMA_TIMEOUT,
    OLLAMA_URL,
    OPENAI_API_KEY,
    OPENAI_MODEL,
    CARD_PROMPT_VARIANTS,
    HEADER_AUTHOR,
    HEADER_DROP_FIELDS,
    HEADER_STATUS,
    PROMPT_VARIANT,
    PROMPT_VARIANTS,
)
from sigmagen.generation.prompts import (
    CARD_SYSTEM_PROMPT,
    SYSTEM_PROMPT,
    build_card_prompt,
    build_generation_prompt,
)
from sigmagen.retrieval.retriever import SigmaGenRetriever
from sigmagen.validation.validator import condition_tokens, validate_sigma_rule

console = Console()


# ---------------------------------------------------------------------------
# Provider abstraction
# ---------------------------------------------------------------------------


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    @abstractmethod
    def generate(self, system: str, user: str) -> str:
        """Send a system + user prompt and return the raw text response."""

    def count_prompt_tokens(self, system: str, user: str) -> int | None:
        """Tokens the prompt takes for this model, or None when it cannot be counted locally."""
        return None


class AnthropicProvider(LLMProvider):
    """Anthropic Claude provider."""

    def __init__(self) -> None:
        """Initialize the Anthropic client."""
        if not ANTHROPIC_API_KEY:
            raise ValueError(
                "ANTHROPIC_API_KEY is not set. "
                "Add it to your .env file or export it as an environment variable."
            )
        import anthropic

        self._client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

    def generate(self, system: str, user: str) -> str:
        """Generate text using Claude."""
        message = self._client.messages.create(
            model=ANTHROPIC_MODEL,
            max_tokens=GENERATION_MAX_TOKENS,
            temperature=GENERATION_TEMPERATURE,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return message.content[0].text


class OpenAIProvider(LLMProvider):
    """OpenAI GPT provider."""

    def __init__(self) -> None:
        """Initialize the OpenAI client."""
        if not OPENAI_API_KEY:
            raise ValueError(
                "OPENAI_API_KEY is not set. "
                "Add it to your .env file or export it as an environment variable."
            )
        import openai

        self._client = openai.OpenAI(api_key=OPENAI_API_KEY)

    def generate(self, system: str, user: str) -> str:
        """Generate text using GPT."""
        response = self._client.chat.completions.create(
            model=OPENAI_MODEL,
            max_tokens=GENERATION_MAX_TOKENS,
            temperature=GENERATION_TEMPERATURE,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return response.choices[0].message.content or ""


class LocalProvider(LLMProvider):
    """In-process local Hugging Face transformers provider.

    Loads a causal-LM checkpoint (HF repo id or local path) and runs generation
    entirely on the local machine — no network call at inference time.
    """

    def __init__(self, model: str | None = None) -> None:
        """Load the tokenizer and model once.

        ``model`` overrides the configured default; otherwise ``LOCAL_MODEL_DIR``
        (a local weights path) is preferred over ``LOCAL_MODEL`` (an HF repo id).
        """
        self._model_id = model or LOCAL_MODEL_DIR or LOCAL_MODEL

        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:  # pragma: no cover - depends on optional deps
            raise ValueError(
                "The 'transformers' and 'torch' packages are required for the local "
                "provider. Install them with: pip install transformers accelerate torch"
            ) from exc

        self._torch = torch
        console.print(f"[dim]Loading local model '{self._model_id}' (first run downloads weights)...[/dim]")

        self._tokenizer = AutoTokenizer.from_pretrained(self._model_id)

        cuda_available = torch.cuda.is_available()
        if LOCAL_DEVICE == "cpu" or not cuda_available:
            dtype = torch.float32
            device_map = "cpu"
        else:
            dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
            device_map = "auto" if LOCAL_DEVICE == "auto" else LOCAL_DEVICE

        self._model = AutoModelForCausalLM.from_pretrained(
            self._model_id,
            torch_dtype=dtype,
            device_map=device_map,
        )
        self._model.eval()
        # One generation at a time per loaded model — concurrent generate() calls on
        # the same weights would multiply activation memory.
        self._generate_lock = threading.Lock()

    def _render(self, system: str, user: str) -> str:
        """The exact prompt text the model sees, via its chat template."""
        tokenizer = self._tokenizer
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        # enable_thinking=False: Qwen3 templates otherwise let the model open its
        # answer with a <think>...</think> block, which breaks YAML parsing.
        # Templates without the switch ignore the extra variable.
        try:
            prompt_text = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True,
                enable_thinking=False,
            )
        except (ValueError, TypeError):
            # Some chat templates reject a separate system role — fold it into the user turn.
            merged = f"{system}\n\n{user}"
            try:
                prompt_text = tokenizer.apply_chat_template(
                    [{"role": "user", "content": merged}],
                    tokenize=False,
                    add_generation_prompt=True,
                    enable_thinking=False,
                )
            except (ValueError, TypeError):
                # No chat template at all — fall back to a plain concatenation.
                prompt_text = merged
        return prompt_text

    def count_prompt_tokens(self, system: str, user: str) -> int | None:
        """Tokens of the rendered prompt (chat template included)."""
        return len(self._tokenizer(self._render(system, user))["input_ids"])

    def generate(self, system: str, user: str) -> str:
        """Generate text with the local model via its chat template."""
        torch = self._torch
        tokenizer = self._tokenizer

        prompt_text = self._render(system, user)
        inputs = tokenizer(prompt_text, return_tensors="pt").to(self._model.device)
        prompt_len = inputs["input_ids"].shape[1]

        # Local-only decoding settings (see config.py): sampling + a repetition
        # penalty stop the endless loops, and the token cap bounds a bad run.
        sampling = (
            dict(do_sample=True, temperature=LOCAL_TEMPERATURE,
                 top_p=LOCAL_TOP_P, top_k=LOCAL_TOP_K)
            if LOCAL_TEMPERATURE > 0 else dict(do_sample=False)
        )
        with self._generate_lock, torch.no_grad():
            output_ids = self._model.generate(
                **inputs,
                max_new_tokens=LOCAL_MAX_NEW_TOKENS,
                repetition_penalty=LOCAL_REPETITION_PENALTY,
                pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
                **sampling,
            )

        # Decode only the newly generated tokens (strip the prompt).
        generated_ids = output_ids[0][prompt_len:]
        return tokenizer.decode(generated_ids, skip_special_tokens=True)


def ollama_api() -> str:
    """"openai" for an OpenAI-compatible endpoint (/v1, e.g. an AI router in front of
    Ollama), else "native" (Ollama's /api); OLLAMA_API overrides the guess from the URL."""
    if OLLAMA_API in ("native", "openai"):
        return OLLAMA_API
    return "openai" if OLLAMA_URL.rstrip("/").endswith("/v1") else "native"


def _ollama_headers() -> dict:
    return {"Authorization": f"Bearer {OLLAMA_API_KEY}"} if OLLAMA_API_KEY else {}


class OllamaProvider(LLMProvider):
    """The same model served by Ollama, directly or through an OpenAI-compatible router.

    - native (``{OLLAMA_URL}/api/chat``): thinking off (``think: false``, as the local
      provider's enable_thinking=False) and every LOCAL_* sampling setting;
    - openai (``{OLLAMA_URL}/chat/completions``, OLLAMA_URL ending in /v1): the standard
      fields (temperature, top_p, max_tokens). top_k, the repetition penalty and the
      thinking switch have no standard field there; the model's Modelfile sets them
      (its TEMPLATE always closes an empty <think></think> block).
    Either way the server applies the model's chat template. OLLAMA_API_KEY, when set,
    is sent as "Authorization: Bearer <key>".
    """

    def __init__(self) -> None:
        """Check the configuration; no connection is made here."""
        if not OLLAMA_URL or not OLLAMA_MODEL:
            raise ValueError(
                "OLLAMA_URL and OLLAMA_MODEL must be set when LLM_PROVIDER=ollama."
            )
        import requests

        self._requests = requests
        self.api = ollama_api()

    def _messages(self, system: str, user: str) -> list[dict]:
        return [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def request_body(self, system: str, user: str) -> dict:
        """The request body for one prompt, for the configured API."""
        if self.api == "openai":
            body = {
                "model": OLLAMA_MODEL,
                "stream": False,
                "messages": self._messages(system, user),
                "temperature": LOCAL_TEMPERATURE,
                "max_tokens": LOCAL_MAX_NEW_TOKENS,
            }
            if LOCAL_TEMPERATURE > 0:
                body["top_p"] = LOCAL_TOP_P
            return body

        options = {
            "temperature": LOCAL_TEMPERATURE,
            "repeat_penalty": LOCAL_REPETITION_PENALTY,
            "num_predict": LOCAL_MAX_NEW_TOKENS,
        }
        if LOCAL_TEMPERATURE > 0:
            options.update(top_p=LOCAL_TOP_P, top_k=LOCAL_TOP_K)
        body = {
            "model": OLLAMA_MODEL,
            "stream": False,
            # Qwen3 would otherwise open its answer with a <think> block (breaks YAML).
            "think": False,
            "messages": self._messages(system, user),
            "options": options,
        }
        if OLLAMA_KEEP_ALIVE:
            body["keep_alive"] = OLLAMA_KEEP_ALIVE
        return body

    def generate(self, system: str, user: str) -> str:
        """Generate text with the model on the server."""
        path = "/chat/completions" if self.api == "openai" else "/api/chat"
        url = f"{OLLAMA_URL}{path}"
        try:
            resp = self._requests.post(url, json=self.request_body(system, user),
                                       headers=_ollama_headers(), timeout=(10, OLLAMA_TIMEOUT))
        except self._requests.RequestException as exc:
            raise RuntimeError(f"Ollama at {OLLAMA_URL} not reachable: {exc}") from exc
        if not resp.ok:
            raise RuntimeError(
                f"Ollama at {OLLAMA_URL} returned {resp.status_code} for model "
                f"'{OLLAMA_MODEL}': {resp.text[:300]}"
            )
        data = resp.json()
        if self.api == "openai":
            choices = data.get("choices") or [{}]
            return (choices[0].get("message") or {}).get("content") or ""
        return (data.get("message") or {}).get("content") or ""


def ollama_model_available() -> bool | None:
    """Whether OLLAMA_MODEL is listed by the server (GET /api/tags, or /models for the
    OpenAI-compatible API); None if unknown (not configured, unreachable, no access)."""
    if not OLLAMA_URL or not OLLAMA_MODEL:
        return None
    import requests

    openai = ollama_api() == "openai"
    try:
        resp = requests.get(f"{OLLAMA_URL}/models" if openai else f"{OLLAMA_URL}/api/tags",
                            headers=_ollama_headers(), timeout=10)
        resp.raise_for_status()
        if openai:
            names = {m.get("id") for m in resp.json().get("data", [])}
        else:
            names = {m.get("name") for m in resp.json().get("models", [])}
    except (requests.RequestException, ValueError):
        return None
    # Ollama lists "name:tag"; a model created without a tag is "name:latest".
    return OLLAMA_MODEL in names or f"{OLLAMA_MODEL}:latest" in names


# Loaded local models, keyed by model id/path. Loading takes seconds to minutes
# and several GiB, so a long-running process (the API) loads each model once.
_local_providers: dict[str, LocalProvider] = {}
_local_providers_lock = threading.Lock()


def _get_local_provider(model: str | None) -> LocalProvider:
    """Return the cached LocalProvider for ``model``, loading it on first use."""
    model_id = model or LOCAL_MODEL_DIR or LOCAL_MODEL
    with _local_providers_lock:
        if model_id not in _local_providers:
            _local_providers[model_id] = LocalProvider(model=model_id)
        return _local_providers[model_id]


def get_provider(override: str | None = None, model: str | None = None) -> LLMProvider:
    """Return an LLM provider based on configuration or override.

    ``model`` is a per-run model override honoured by the local provider; the
    remote providers read their model from configuration and ignore it.

    Raises ``ValueError`` if the requested provider's API key is missing.
    """
    provider_name = (override or LLM_PROVIDER).lower()

    if provider_name == "anthropic":
        return AnthropicProvider()
    if provider_name == "openai":
        return OpenAIProvider()
    if provider_name == "local":
        return _get_local_provider(model)
    if provider_name == "ollama":
        return OllamaProvider()

    raise ValueError(
        f"Unknown LLM provider '{provider_name}'. "
        f"Set LLM_PROVIDER to 'anthropic', 'openai', 'local' or 'ollama'."
    )


# ---------------------------------------------------------------------------
# Generated rule dataclass
# ---------------------------------------------------------------------------


@dataclass
class GeneratedRule:
    """A single generated Sigma rule with validation results."""

    raw_yaml: str
    parsed: dict = field(default_factory=dict)
    technique_ids: list[str] = field(default_factory=list)
    valid: bool = False
    validation_errors: list[str] = field(default_factory=list)
    # The model's own YAML before the header step, and what that step changed.
    model_yaml: str = ""
    header_fields: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


def _slugify(text: str) -> str:
    """Convert text to a filesystem-safe slug."""
    slug = text.lower().strip()
    slug = re.sub(r"[^\w\s-]", "", slug)
    slug = re.sub(r"[\s_]+", "_", slug)
    slug = slug.strip("_")
    return slug[:80] or "sigma_rule"


def _strip_reasoning(text: str) -> str:
    """Remove a model's <think>...</think> reasoning block ahead of the YAML.

    Keeps what follows the last </think>; an unclosed <think> left after that
    means the output was cut off mid-reasoning, so it is dropped as well.
    """
    if "</think>" in text:
        text = text.rsplit("</think>", 1)[1]
    if "<think>" in text:
        text = text.split("<think>", 1)[0]
    return text.strip()


_TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
# Leading keys of a rule after the header step, in this order; the rest keep the model's order.
_HEADER_ORDER = ("title", "id", "status", "description", "author", "date", "tags")


def set_header_fields(parsed: dict, techniques: list[dict] | None = None) -> tuple[dict, list[str]]:
    """Set a rule's header fields in code instead of trusting the model.

    - ``id``: a new UUID; ``date``: today (YYYY-MM-DD); ``author``: HEADER_AUTHOR;
      ``status``: HEADER_STATUS.
    - HEADER_DROP_FIELDS (``references``, ``modified``) are removed: the model
      invents them.
    - With ``techniques`` (``[{"id": "T1046", "tactic": "discovery"}, ...]``, known
      for case rules) the model's ``attack.*`` tags are replaced by the tactic and
      technique tags; other tags are kept. Without them the tags stay as written.

    Returns the new rule dict (header keys first) and the names of the fields changed.
    """
    rule = dict(parsed)
    changed: list[str] = []

    def put(key, value):
        if rule.get(key) != value:
            changed.append(key)
        rule[key] = value

    put("id", str(uuid.uuid4()))
    put("date", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    put("author", HEADER_AUTHOR)
    put("status", HEADER_STATUS)
    for key in HEADER_DROP_FIELDS:
        if key in rule:
            del rule[key]
            changed.append(key)
    if techniques:
        tags = rule.get("tags") if isinstance(rule.get("tags"), list) else []
        kept = [t for t in tags if not str(t).lower().startswith("attack.")]
        attack = []
        for t in techniques:
            for tag in (f"attack.{t['tactic']}", f"attack.{t['id'].lower()}"):
                if tag not in attack:
                    attack.append(tag)
        put("tags", attack + kept)

    ordered = {k: rule[k] for k in _HEADER_ORDER if k in rule}
    ordered.update((k, v) for k, v in rule.items() if k not in ordered)
    return ordered, changed


def repair_condition(parsed: dict) -> list[str]:
    """Rewrite a bare wildcard in the detection's condition (``selection_*``, which
    no Sigma parser accepts) to ``1 of selection_*``, in place. Returns what was changed."""
    detection = parsed.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        return []
    tokens = condition_tokens(detection["condition"])
    fixed = []
    for i, tok in enumerate(tokens):
        if "*" in tok and (i == 0 or tokens[i - 1].lower() != "of"):
            fixed += ["1", "of"]
        fixed.append(tok)
    if fixed == tokens:
        return []
    old = detection["condition"]
    detection["condition"] = " ".join(fixed).replace("( ", "(").replace(" )", ")")
    return [f"condition: {old} -> {detection['condition']}"]


def _strip_markdown_fences(text: str) -> str:
    """Remove markdown code fences if the LLM wrapped its output."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first line (```yaml or ```)
        lines = lines[1:]
        # Remove last line if it's ```
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)
    return text.strip()


class SigmaGenGenerator:
    """Orchestrates retrieval + LLM generation + validation of Sigma rules."""

    def __init__(
        self,
        provider_override: str | None = None,
        model_override: str | None = None,
    ) -> None:
        """Initialize the retriever and LLM provider."""
        self._retriever = SigmaGenRetriever()
        self._provider = get_provider(override=provider_override, model=model_override)

    @staticmethod
    def _clean_input(input_text: str) -> str:
        input_text = input_text.strip()
        if not input_text:
            raise ValueError("Input text cannot be empty.")
        return input_text[:10_000]

    @staticmethod
    def resolve_variant(prompt_variant: str | None) -> str:
        """The prompt variant to use: ``prompt_variant`` or the configured default."""
        variant = prompt_variant or PROMPT_VARIANT
        if variant not in PROMPT_VARIANTS:
            raise ValueError(f"Unknown prompt variant '{variant}'. Valid: {PROMPT_VARIANTS}")
        return variant

    def build_prompt(self, input_text: str, prompt_variant: str | None = None) -> tuple[str, str]:
        """Return the (system, user) prompt for ``input_text``.

        "full": RAG retrieval (ATT&CK + Sigma examples) + the original prompt.
        "v0", "v1", "v2": the model card's format, no retrieval (the variants differ
                    only in the input text the caller builds).
        """
        input_text = self._clean_input(input_text)
        if self.resolve_variant(prompt_variant) in CARD_PROMPT_VARIANTS:
            return CARD_SYSTEM_PROMPT, build_card_prompt(input_text)

        console.print("[bold blue]Retrieving context from knowledge base...[/bold blue]")
        retrieval_result = self._retriever.retrieve(input_text)
        console.print(
            f"  Retrieved {len(retrieval_result.techniques)} techniques, "
            f"{len(retrieval_result.sigma_rules)} existing rules"
        )
        return SYSTEM_PROMPT, build_generation_prompt(retrieval_result, input_text)

    def count_prompt_tokens(self, system: str, user: str) -> int | None:
        """Prompt size in the model's tokens (local provider only, else None)."""
        return self._provider.count_prompt_tokens(system, user)

    def generate(self, input_text: str, n_rules: int = 1,
                 prompt_variant: str | None = None,
                 techniques: list[dict] | None = None) -> list[GeneratedRule]:
        """Generate Sigma rules for the given input.

        1. Build the prompt for the variant (see ``build_prompt``).
        2. Call the LLM: once for "full" (the prompt asks for several rules);
           ``n_rules`` times for "v0"/"v1"/"v2", whose format yields one rule per call.
        3. Parse each response into individual YAML blocks.
        4. Set each rule's header fields in code (``set_header_fields``; ATT&CK
           tags from ``techniques`` when given), then validate it.

        Returns a list of ``GeneratedRule`` objects.
        """
        if not 1 <= n_rules <= 5:
            raise ValueError(f"n_rules must be between 1 and 5, got {n_rules}")
        variant = self.resolve_variant(prompt_variant)
        system_prompt, user_prompt = self.build_prompt(input_text, variant)
        calls = n_rules if variant in CARD_PROMPT_VARIANTS else 1

        generated: list[GeneratedRule] = []
        for _ in range(calls):
            console.print(f"[bold blue]Generating rules via {LLM_PROVIDER} "
                          f"(prompt '{variant}')...[/bold blue]")
            raw_response = self._provider.generate(system_prompt, user_prompt)
            raw_response = _strip_markdown_fences(_strip_reasoning(raw_response))

            # Parse into individual rule blocks
            blocks = self._split_yaml_blocks(raw_response)
            console.print(f"  LLM returned {len(blocks)} rule(s)")

            # Validate each block
            for block in blocks:
                generated.append(self._parse_and_validate(block, techniques))

        return generated

    def generate_to_files(
        self,
        input_text: str,
        output_dir: Path,
        n_rules: int = 1,
    ) -> list[Path]:
        """Generate rules and write valid ones to YAML files.

        Returns a list of paths to the written files.
        """
        rules = self.generate(input_text, n_rules=n_rules)
        output_dir.mkdir(parents=True, exist_ok=True)

        written: list[Path] = []
        for i, rule in enumerate(rules):
            if not rule.valid:
                console.print(
                    f"[yellow]Skipping invalid rule {i + 1}: "
                    f"{', '.join(rule.validation_errors)}[/yellow]"
                )
                continue

            title = rule.parsed.get("title", f"sigma_rule_{i}")
            slug = _slugify(title)
            filename = f"{slug}.yml"
            path = output_dir / filename

            # Avoid overwriting
            counter = 1
            while path.exists():
                path = output_dir / f"{slug}_{counter}.yml"
                counter += 1

            path.write_text(rule.raw_yaml, encoding="utf-8")
            written.append(path)
            console.print(f"[green]Wrote: {path}[/green]")

        return written

    @staticmethod
    def _split_yaml_blocks(text: str) -> list[str]:
        """Split LLM response on YAML document separators (---)."""
        blocks: list[str] = []
        current_lines: list[str] = []

        for line in text.split("\n"):
            if line.strip() == "---" and current_lines:
                block = "\n".join(current_lines).strip()
                if block:
                    blocks.append(block)
                current_lines = []
            else:
                current_lines.append(line)

        # Last block
        if current_lines:
            block = "\n".join(current_lines).strip()
            if block:
                blocks.append(block)

        return blocks if blocks else [text.strip()]

    @staticmethod
    def _parse_and_validate(yaml_text: str, techniques: list[dict] | None = None) -> GeneratedRule:
        """Parse a YAML block, set its header fields and validate it as a Sigma rule."""
        rule = GeneratedRule(raw_yaml=yaml_text, model_yaml=yaml_text)

        try:
            parsed = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            rule.validation_errors.append(f"YAML parse error: {exc}")
            return rule

        if not isinstance(parsed, dict):
            rule.validation_errors.append("Parsed YAML is not a mapping")
            return rule

        # Header fields come from code, not the model (see set_header_fields).
        parsed, rule.header_fields = set_header_fields(parsed, techniques)
        # A mechanical repair of the model's condition (error catalogue #18).
        rule.header_fields += repair_condition(parsed)
        rule.parsed = parsed
        rule.raw_yaml = yaml.safe_dump(parsed, default_flow_style=False, sort_keys=False,
                                       allow_unicode=True, width=1000)

        # Extract technique IDs from tags
        tags = parsed.get("tags", [])
        if isinstance(tags, list):
            for tag in tags:
                m = _TECHNIQUE_TAG_RE.match(str(tag))
                if m:
                    rule.technique_ids.append(m.group(1).upper())

        # Validate
        validation = validate_sigma_rule(parsed)
        rule.valid = validation.valid
        rule.validation_errors = validation.errors

        return rule

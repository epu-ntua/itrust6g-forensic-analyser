"""Central configuration loaded from environment variables via python-dotenv."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------

BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = Path(os.getenv("SIGMAGEN_DATA_DIR") or (BASE_DIR / "data"))
ATTACK_DIR: Path = DATA_DIR / "attack"
SIGMA_DIR: Path = DATA_DIR / "sigma"
CHROMA_DIR: Path = DATA_DIR / "chroma"

for _d in (DATA_DIR, ATTACK_DIR, SIGMA_DIR, CHROMA_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Forensic case folders (the backend's DataProcessing volume), read by
# POST /generate/case. Not created here: it is a mount, not SigmaGen's own data.
CASES_DIR: Path = Path(os.getenv("SIGMAGEN_CASES_DIR") or "/data/cases")

# ---------------------------------------------------------------------------
# ATT&CK data source
# ---------------------------------------------------------------------------

ATTACK_JSON_URL: str = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
ATTACK_JSON_PATH: Path = ATTACK_DIR / "enterprise-attack.json"

# ---------------------------------------------------------------------------
# Sigma data source
# ---------------------------------------------------------------------------

SIGMA_REPO_URL: str = "https://github.com/SigmaHQ/sigma.git"
SIGMA_REPO_DIR: Path = SIGMA_DIR / "sigma"
SIGMA_STABLE_RULES_DIR: Path = SIGMA_REPO_DIR / "rules"

# ---------------------------------------------------------------------------
# ChromaDB
# ---------------------------------------------------------------------------

ATTACK_COLLECTION: str = "attack_techniques"
SIGMA_COLLECTION: str = "sigma_rules"
CHROMA_BATCH_SIZE: int = 100

# ---------------------------------------------------------------------------
# Embedding model
# ---------------------------------------------------------------------------

EMBEDDING_MODEL: str = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# ---------------------------------------------------------------------------
# LLM provider
# ---------------------------------------------------------------------------

LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "anthropic").lower()
ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o")

# Local, in-process Hugging Face model — used when LLM_PROVIDER=local.
# LOCAL_MODEL accepts any Hugging Face repo id (e.g. "e12ex2/Qwen3-1.7B-SigmaRL")
# or a path to a local weights directory. Runs fully offline after the first download.
LOCAL_MODEL: str = os.getenv("LOCAL_MODEL", "e12ex2/Qwen3-1.7B-SigmaRL")
LOCAL_DEVICE: str = os.getenv("LOCAL_DEVICE", "auto")  # "auto" | "cpu" | "cuda"
# Optional local weights path override. Split on '#': dotenv keeps a trailing
# comment as part of the value on an empty key, which yields a bogus path.
LOCAL_MODEL_DIR: str = os.getenv("LOCAL_MODEL_DIR", "./models/Qwen3-1.7B-SigmaRL")
# LOCAL_MODEL_DIR: str = os.getenv("LOCAL_MODEL_DIR", "").split("#")[0].strip()

# Ollama server running the same model — used when LLM_PROVIDER=ollama (prod: the
# shared Ollama; local runs keep LLM_PROVIDER=local). Sampling comes from the LOCAL_*
# settings below, so both providers drive the model the same way.
OLLAMA_URL: str = os.getenv("OLLAMA_URL", "").rstrip("/")
# "native" (Ollama's /api) or "openai" (OpenAI-compatible, e.g. an AI router at .../v1);
# empty/"auto": "openai" when OLLAMA_URL ends with /v1, else "native".
OLLAMA_API: str = os.getenv("OLLAMA_API", "auto").strip().lower()
# Sent as "Authorization: Bearer <key>" when set (e.g. the AI router's API key).
OLLAMA_API_KEY: str = os.getenv("OLLAMA_API_KEY", "")
OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "")
OLLAMA_TIMEOUT: float = float(os.getenv("OLLAMA_TIMEOUT", "600"))
# How long Ollama keeps the model loaded after a request (e.g. "30m"); empty: server default.
OLLAMA_KEEP_ALIVE: str = os.getenv("OLLAMA_KEEP_ALIVE", "")

# ---------------------------------------------------------------------------
# Generation parameters
# ---------------------------------------------------------------------------

GENERATION_TEMPERATURE: float = 0.2
GENERATION_MAX_TOKENS: int = 4096

# Local and ollama providers only (anthropic/openai keep the values above). Qwen3's guidance
# for non-thinking mode is temperature 0.7 / top_p 0.8 / top_k 20: near-greedy
# decoding (0.2) makes small Qwen3 models loop until max tokens. The model was
# fine-tuned on 512-token sequences, so one rule fits well within 1024 tokens.
LOCAL_TEMPERATURE: float = float(os.getenv("LOCAL_TEMPERATURE", "0.7"))
LOCAL_TOP_P: float = float(os.getenv("LOCAL_TOP_P", "0.8"))
LOCAL_TOP_K: int = int(os.getenv("LOCAL_TOP_K", "20"))
LOCAL_REPETITION_PENALTY: float = float(os.getenv("LOCAL_REPETITION_PENALTY", "1.1"))
LOCAL_MAX_NEW_TOKENS: int = int(os.getenv("LOCAL_MAX_NEW_TOKENS", "1024"))

# Prompt used when a request names none:
#   "full"  the original RAG prompt (prompts.SYSTEM_PROMPT + build_generation_prompt)
#   "v0"    the local model's own training format from its model card
#           (prompts.CARD_SYSTEM_PROMPT + build_card_prompt): no retrieval, one rule per call
#   "v1"    the v0 prompt; the case input adds the observed network behaviour and
#           port from the DPI evidence (api/case_input.py V1_TEMPLATES)
#   "v2"    the v0 prompt; the case input adds the attack's ATT&CK technique
#           (api/case_input.py ATTACK_TECHNIQUES)
# v1 and v2 differ from v0 only in the input text.
PROMPT_VARIANTS: tuple[str, ...] = ("full", "v0", "v1", "v2")
# Variants that use the model card's prompt (no retrieval, one rule per call).
CARD_PROMPT_VARIANTS: tuple[str, ...] = ("v0", "v1", "v2")
# Default v1: 78% valid in tests (v0 98%, full 0%), but v1 carries the observed behaviour
# and port into the rule (sigmagen_model_changes.md, 2026-10-11).
PROMPT_VARIANT: str = os.getenv("SIGMAGEN_PROMPT_VARIANT", "v1")

# Header fields set in code on every generated rule that parses (the model
# invents them: real SigmaHQ authors, old dates, made-up references).
HEADER_AUTHOR: str = "SigmaGen"
HEADER_STATUS: str = "experimental"
HEADER_DROP_FIELDS: tuple[str, ...] = ("references", "modified")

# ---------------------------------------------------------------------------
# RAG retrieval
# ---------------------------------------------------------------------------

RAG_TOP_K: int = 5

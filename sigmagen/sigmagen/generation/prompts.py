"""Prompt templates for Sigma rule generation."""
from __future__ import annotations

from sigmagen.retrieval.retriever import RetrievalResult

SYSTEM_PROMPT = """\
You are an expert detection engineer specializing in Sigma detection rules and \
the MITRE ATT&CK framework. You have deep knowledge of Windows, Linux, and \
cloud telemetry, SIEM log sources, and adversary tradecraft.

Your task is to generate production-ready Sigma YAML detection rules that a \
SOC analyst can deploy directly into their SIEM with minimal tuning.

Every rule you produce MUST include ALL of the following fields:

  title        — concise, descriptive, starts with a verb or noun
  id           — a freshly generated UUID v4
  status       — experimental
  description  — 2-4 sentences explaining what the rule detects and why it matters
  references   — at least one URL (MITRE technique page, vendor advisory, blog)
  author       — "SigmaGen"
  date         — today's date in YYYY/MM/DD format
  tags         — list including:
                   - MITRE ATT&CK technique IDs in lowercase format: attack.tXXXX.XXX
                   - MITRE tactic name: attack.<tactic> (e.g. attack.execution)
  logsource    — MUST have at least one of: category, product, service
                   Choose the logsource that matches the actual telemetry for the technique.
                   Common patterns:
                     process_creation → category: process_creation, product: windows
                     powershell       → category: ps_script, product: windows
                     network          → category: firewall or proxy
                     file events      → category: file_event
                     registry         → category: registry_event, product: windows
  detection    — MUST contain:
                   - One or more named selection blocks (selection, selection_*) with \
SPECIFIC field-value conditions — never use "selection: *" or match-all patterns
                   - A "condition" key that references the selections by name
                   - For robust rules, use a filter block to suppress known false positives
                   Example detection structure:
                     detection:
                       selection:
                         ParentImage|endswith: '\\cmd.exe'
                         CommandLine|contains|all:
                           - 'certutil'
                           - '-urlcache'
                       filter_legitimate:
                         CommandLine|contains: 'update.microsoft.com'
                       condition: selection and not filter_legitimate
  falsepositives — at least one entry (even if "Unlikely" or "Legitimate admin usage")
  level        — one of: informational, low, medium, high, critical
                   Choose based on confidence and impact:
                     critical = high confidence + high impact
                     high     = high confidence OR high impact
                     medium   = moderate confidence, needs triage
                     low      = noisy but useful for correlation
                     informational = context enrichment only

OUTPUT FORMAT:
- Output ONLY valid Sigma YAML — no markdown code fences, no explanations before or after.
- If generating multiple rules, separate them with a line containing only "---".
- Ensure proper YAML indentation (2 spaces).
- Do NOT wrap the output in ```yaml``` or any other markers.\
"""


# The local model's training format, word for word from its model card
# (e12ex2/Qwen3-1.7B-SigmaRL): a one-sentence system prompt and a one-line request
# with a short threat description. Used by the "v0" prompt variant.
CARD_SYSTEM_PROMPT = (
    "You are a detection engineer. Given a threat description, output a single "
    "valid Sigma detection rule in YAML. Output only the YAML, no prose, no code fences."
)


def build_card_prompt(description: str) -> str:
    """User turn in the model card's format: one rule for a short threat description."""
    return f"Write a Sigma rule that detects: {description}"


def build_generation_prompt(retrieval_result: RetrievalResult, user_input: str) -> str:
    """Build the user-turn prompt from retrieval context and user input.

    Includes:
    - The user's original input
    - Retrieved ATT&CK technique metadata
    - Up to 3 most relevant existing Sigma rules as examples
    - Generation instructions
    """
    sections: list[str] = []

    # --- User request ---
    sections.append(f"## User Request\n{user_input}")

    # --- ATT&CK context ---
    if retrieval_result.techniques:
        sections.append("## ATT&CK Technique Context")
        for rt in retrieval_result.techniques[:3]:
            t = rt.technique
            block = [f"**{t.technique_id} — {t.name}** (relevance: {rt.score:.2f})"]
            if t.tactics:
                block.append(f"  Tactics: {', '.join(t.tactics)}")
            if t.platforms:
                block.append(f"  Platforms: {', '.join(t.platforms)}")
            if t.data_sources:
                block.append(f"  Data Sources: {', '.join(t.data_sources)}")
            if t.detection:
                det_text = t.detection[:800]
                block.append(f"  Detection Guidance:\n    {det_text}")
            sections.append("\n".join(block))

    # --- Existing Sigma rule examples ---
    if retrieval_result.sigma_rules:
        sections.append("## Existing Sigma Rule Examples (for style and structure reference)")
        for rr in retrieval_result.sigma_rules[:3]:
            r = rr.rule
            example_parts = [f"### {r.title} (relevance: {rr.score:.2f})"]
            if r.raw_yaml:
                # Show the raw YAML so the LLM can learn the format
                yaml_preview = r.raw_yaml[:1500]
                example_parts.append(yaml_preview)
            else:
                # Reconstruct from metadata
                example_parts.append(f"  Level: {r.level}")
                example_parts.append(f"  Logsource: {r.logsource}")
                if r.technique_ids:
                    example_parts.append(f"  Techniques: {', '.join(r.technique_ids)}")
            sections.append("\n".join(example_parts))

    # --- Instructions ---
    n_hint = "1-3 Sigma detection rules"
    sections.append(
        f"## Instructions\n"
        f"Generate {n_hint} for the request above. Each rule must target "
        f"a distinct detection angle (e.g. process creation, script logging, "
        f"network indicators) when multiple angles are available.\n\n"
        f"Use the ATT&CK context and existing Sigma examples above as reference "
        f"for detection logic and logsource selection.\n\n"
        f"Output only valid YAML. If generating multiple rules, separate them "
        f"with --- on its own line."
    )

    return "\n\n".join(sections)

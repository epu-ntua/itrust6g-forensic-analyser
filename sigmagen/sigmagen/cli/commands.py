"""Click CLI for SigmaGen — all commands use Rich for output."""
from __future__ import annotations

import re as _re
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

console = Console()

# ---------------------------------------------------------------------------
# Shell completion helpers
# ---------------------------------------------------------------------------

_technique_id_cache: list[str] | None = None


def _load_technique_ids() -> list[str]:
    """Load all technique IDs from ChromaDB for shell completion.

    Results are cached in-process so repeated tab presses are instant.
    Falls back to an empty list if the collection isn't built yet.
    """
    global _technique_id_cache
    if _technique_id_cache is not None:
        return _technique_id_cache

    try:
        from sigmagen.embeddings.pipeline import get_collection
        from sigmagen.config import ATTACK_COLLECTION

        col = get_collection(ATTACK_COLLECTION)
        result = col.get(include=["metadatas"])
        ids = sorted({m["technique_id"] for m in result["metadatas"] if "technique_id" in m})
        _technique_id_cache = ids
    except Exception:
        _technique_id_cache = []
    return _technique_id_cache


class TechniqueType(click.ParamType):
    """Click parameter type with shell completion for ATT&CK technique IDs."""

    name = "technique_id"

    def shell_complete(
        self, ctx: click.Context, param: click.Parameter, incomplete: str
    ) -> list[click.shell_completion.CompletionItem]:
        """Return matching technique IDs for tab completion."""
        from click.shell_completion import CompletionItem

        prefix = incomplete.upper()
        return [
            CompletionItem(tid)
            for tid in _load_technique_ids()
            if tid.startswith(prefix)
        ]


TECHNIQUE = TechniqueType()


def _slugify(text: str) -> str:
    """Convert text to a filesystem-safe slug."""
    slug = _re.sub(r"[^\w\s-]", "", text.lower())
    slug = _re.sub(r"[\s_]+", "_", slug).strip("_")
    return slug[:80] or "sigma_rule"


def _check_api_key() -> tuple[bool, str, str]:
    """Check whether the active LLM provider has an API key set.

    Returns (is_set, provider_name, env_var_name).
    """
    from sigmagen.config import ANTHROPIC_API_KEY, LLM_PROVIDER, OPENAI_API_KEY

    if LLM_PROVIDER == "local":
        # A local, in-process model needs no API key — always "set".
        return True, "local", ""
    if LLM_PROVIDER == "openai":
        return bool(OPENAI_API_KEY), "openai", "OPENAI_API_KEY"
    return bool(ANTHROPIC_API_KEY), "anthropic", "ANTHROPIC_API_KEY"


def _api_key_error(env_var: str) -> None:
    """Print a helpful error when the API key is missing and exit."""
    console.print()
    console.print("[bold red]x No API key found.[/bold red]")
    console.print(f"  Add [cyan]{env_var}[/cyan] to your .env file.")
    console.print("  Run: [dim]cp .env.example .env[/dim]")
    console.print()
    sys.exit(1)


def _read_telemetry_file(path_str: str) -> str:
    """Read a telemetry file with validation. Exits on errors."""
    p = Path(path_str)
    if not p.exists():
        console.print(f"[bold red]x File not found:[/bold red] {path_str}")
        sys.exit(1)
    if not p.is_file():
        console.print(f"[bold red]x Not a file:[/bold red] {path_str}")
        sys.exit(1)
    try:
        text = p.read_text(encoding="utf-8")[:5000]
    except UnicodeDecodeError:
        console.print(f"[bold red]x[/bold red] File is not valid UTF-8 text: {path_str}")
        sys.exit(1)
    except OSError as exc:
        console.print(f"[bold red]x[/bold red] Cannot read file: {exc}")
        sys.exit(1)
    if not text.strip():
        console.print(f"[bold red]x[/bold red] File is empty: {path_str}")
        sys.exit(1)
    return text


def _check_knowledge_base() -> None:
    """Check that ChromaDB collections are populated. Exits with guidance if not."""
    from sigmagen.embeddings.pipeline import get_collection_stats

    stats = get_collection_stats()
    empty = [name for name, count in stats.items() if count == 0]
    if empty:
        console.print("[bold red]x Knowledge base is not ready.[/bold red]")
        for name in empty:
            console.print(f"  - {name} collection is empty")
        console.print("\n  Run: [cyan]sigmagen ingest all[/cyan]")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Root group
# ---------------------------------------------------------------------------


@click.group()
@click.version_option(package_name="sigmagen")
def cli() -> None:
    """SigmaGen — AI-powered Sigma rule generator using MITRE ATT&CK and RAG."""


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--force", is_flag=True, help="Force re-download even if data exists.")
def init(force: bool) -> None:
    """First-run setup wizard — configure API key and build the knowledge base."""
    from sigmagen.config import LLM_PROVIDER
    from sigmagen.embeddings.pipeline import get_collection_stats

    console.print(Panel("[bold blue]SigmaGen Setup Wizard[/bold blue]", expand=False))

    # Step 1 — Check API key
    console.print("\n[bold]Step 1/3[/bold]  Checking API key...")
    key_set, provider, env_var = _check_api_key()

    if provider == "local":
        from sigmagen.config import LOCAL_MODEL

        console.print(
            f"  [green]v[/green] Local provider — no API key needed "
            f"(model: [cyan]{LOCAL_MODEL}[/cyan])"
        )
    elif key_set:
        console.print(f"  [green]v[/green] {env_var} is set (provider: {provider})")
    else:
        console.print(f"  [red]x[/red] {env_var} is not set.")
        console.print()
        key_value = click.prompt(
            f"  Paste your {env_var} (or press Enter to skip and set it later)",
            default="",
            show_default=False,
        )
        if key_value.strip():
            env_path = Path(".env")
            if env_path.exists():
                text = env_path.read_text(encoding="utf-8")
                if f"{env_var}=" in text:
                    text = _re.sub(
                        rf"^{env_var}=.*$",
                        f"{env_var}={key_value.strip()}",
                        text,
                        flags=_re.MULTILINE,
                    )
                else:
                    text += f"\n{env_var}={key_value.strip()}\n"
                env_path.write_text(text, encoding="utf-8")
            else:
                env_path.write_text(f"{env_var}={key_value.strip()}\n", encoding="utf-8")
            console.print(f"  [green]v[/green] Saved to .env")
        else:
            console.print("  [yellow]![/yellow] Skipped — you can add it to .env later.")

    # Step 2 — Check knowledge base
    console.print("\n[bold]Step 2/3[/bold]  Checking knowledge base...")
    stats = get_collection_stats()
    attack_ready = stats.get("attack_techniques", 0) > 0
    sigma_ready = stats.get("sigma_rules", 0) > 0

    if attack_ready and sigma_ready and not force:
        console.print(
            f"  [green]v[/green] ATT&CK techniques: {stats['attack_techniques']}"
        )
        console.print(f"  [green]v[/green] Sigma rules: {stats['sigma_rules']}")
        console.print("  Knowledge base is ready. Use --force to rebuild.")
    else:
        if not force:
            console.print("  [yellow]![/yellow] Knowledge base is empty or incomplete.")
        run_ingest = click.confirm("  Run ingestion now? (downloads ~50 MB, takes ~5 min)", default=True)
        if run_ingest:
            console.print()
            _run_full_ingest(force=force)
        else:
            console.print("  [yellow]![/yellow] Skipped — run [cyan]sigmagen ingest all[/cyan] when ready.")

    # Step 3 — Confirm
    console.print("\n[bold]Step 3/3[/bold]  Verifying setup...")
    stats = get_collection_stats()
    key_set, _, _ = _check_api_key()
    all_good = key_set and all(v > 0 for v in stats.values())

    if all_good:
        console.print("  [green]v[/green] Everything looks good!")
        console.print()
        console.print(Panel(
            "[bold green]Ready to generate.[/bold green]\n\n"
            "  sigmagen generate --technique T1059.001\n"
            "  sigmagen generate --description \"certutil download cradle\"",
            title="Next steps",
            expand=False,
        ))
    else:
        console.print("  [yellow]![/yellow] Setup is incomplete:")
        if not key_set:
            console.print("    - API key not set")
        for name, count in stats.items():
            if count == 0:
                console.print(f"    - {name} collection is empty")
        console.print("\n  Fix these and run [cyan]sigmagen init[/cyan] again.")


def _run_full_ingest(force: bool = False) -> None:
    """Run the full ATT&CK + Sigma ingestion pipeline."""
    from sigmagen.ingestion.attack import load_attack_techniques
    from sigmagen.ingestion.sigma import clone_sigma_repo, load_sigma_rules
    from sigmagen.embeddings.pipeline import embed_attack_techniques, embed_sigma_rules

    console.rule("[bold blue]ATT&CK Ingestion[/bold blue]")
    techniques = load_attack_techniques(force_download=force)
    console.rule("[bold blue]Embedding ATT&CK Techniques[/bold blue]")
    embed_attack_techniques(techniques, force=force)

    console.rule("[bold blue]Sigma Ingestion[/bold blue]")
    clone_sigma_repo(force=force)
    rules = load_sigma_rules()
    console.rule("[bold blue]Embedding Sigma Rules[/bold blue]")
    embed_sigma_rules(rules, force=force)

    console.rule("[bold green]Ingestion Complete[/bold green]")


# ---------------------------------------------------------------------------
# ingest group
# ---------------------------------------------------------------------------


@cli.group()
def ingest() -> None:
    """Ingest ATT&CK techniques and Sigma rules into the knowledge base."""


@ingest.command("attack")
@click.option("--force", is_flag=True, help="Re-download and rebuild the ATT&CK collection.")
def ingest_attack(force: bool) -> None:
    """Download and embed MITRE ATT&CK Enterprise techniques."""
    try:
        from sigmagen.ingestion.attack import load_attack_techniques
        from sigmagen.embeddings.pipeline import embed_attack_techniques

        console.rule("[bold blue]ATT&CK Ingestion[/bold blue]")
        techniques = load_attack_techniques(force_download=force)
        console.rule("[bold blue]Embedding ATT&CK Techniques[/bold blue]")
        embed_attack_techniques(techniques, force=force)
        console.rule("[bold green]ATT&CK Ingestion Complete[/bold green]")
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)


@ingest.command("sigma")
@click.option("--force", is_flag=True, help="Re-clone and rebuild the Sigma collection.")
@click.option(
    "--full-corpus", is_flag=True, help="Scan the entire Sigma repo, not just stable rules."
)
def ingest_sigma(force: bool, full_corpus: bool) -> None:
    """Clone and embed SigmaHQ detection rules."""
    try:
        from sigmagen.ingestion.sigma import clone_sigma_repo, load_sigma_rules
        from sigmagen.embeddings.pipeline import embed_sigma_rules

        console.rule("[bold blue]Sigma Ingestion[/bold blue]")
        clone_sigma_repo(force=force)
        rules = load_sigma_rules(full_corpus=full_corpus)
        console.rule("[bold blue]Embedding Sigma Rules[/bold blue]")
        embed_sigma_rules(rules, force=force)
        console.rule("[bold green]Sigma Ingestion Complete[/bold green]")
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)


@ingest.command("all")
@click.option("--force", is_flag=True, help="Force re-download and rebuild all collections.")
@click.option(
    "--full-corpus", is_flag=True, help="Scan the entire Sigma repo, not just stable rules."
)
def ingest_all(force: bool, full_corpus: bool) -> None:
    """Ingest both ATT&CK techniques and Sigma rules."""
    try:
        from sigmagen.ingestion.attack import load_attack_techniques
        from sigmagen.ingestion.sigma import clone_sigma_repo, load_sigma_rules
        from sigmagen.embeddings.pipeline import (
            embed_attack_techniques,
            embed_sigma_rules,
            print_status_table,
        )

        # ATT&CK
        console.rule("[bold blue]ATT&CK Ingestion[/bold blue]")
        techniques = load_attack_techniques(force_download=force)
        console.rule("[bold blue]Embedding ATT&CK Techniques[/bold blue]")
        embed_attack_techniques(techniques, force=force)

        # Sigma
        console.rule("[bold blue]Sigma Ingestion[/bold blue]")
        clone_sigma_repo(force=force)
        rules = load_sigma_rules(full_corpus=full_corpus)
        console.rule("[bold blue]Embedding Sigma Rules[/bold blue]")
        embed_sigma_rules(rules, force=force)

        # Summary
        console.rule("[bold green]Ingestion Complete[/bold green]")
        print_status_table()
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------


_TECHNIQUE_ID_RE = _re.compile(r"^T\d{4}(\.\d{3})?$", _re.IGNORECASE)


def _validate_technique_id(value: str) -> str:
    """Validate and normalize a technique ID. Exits on invalid input."""
    tid = value.strip().upper()
    if not _TECHNIQUE_ID_RE.match(tid):
        console.print(
            f"[bold red]x[/bold red] '{value}' is not a valid ATT&CK technique ID.\n"
            f"  Expected format: T1059 or T1059.001"
        )
        sys.exit(1)
    return tid


def _interactive_generate() -> tuple[str, str | None, int]:
    """Prompt the user interactively for generation inputs.

    Returns (input_text, provider_override, n_rules).
    """
    console.print()
    input_type = click.prompt(
        "  Input type",
        type=click.Choice(["technique", "description", "telemetry"], case_sensitive=False),
    )

    if input_type == "technique":
        value = click.prompt("  Technique ID (e.g. T1059.001)")
        input_text = _validate_technique_id(value)
    elif input_type == "telemetry":
        path_str = click.prompt("  Path to telemetry/log file")
        input_text = _read_telemetry_file(path_str)
    else:
        input_text = click.prompt("  Describe the attack behavior")
        if not input_text.strip() or len(input_text.strip()) < 5:
            console.print("[bold red]x[/bold red] Description is too short. Be specific about the attack behavior.")
            sys.exit(1)

    n_rules = click.prompt("  How many rules? (1-5)", type=click.IntRange(1, 5), default=1)

    return input_text, None, n_rules


@cli.command()
@click.option("--technique", "-t", default=None, type=TECHNIQUE, help="ATT&CK technique ID (e.g. T1059.001).")
@click.option("--telemetry", "-T", default=None, help="Path to a log/telemetry file.")
@click.option("--description", "-d", default=None, help="Free-text attack description.")
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default="./output",
    help="Directory to write generated rules.",
)
@click.option("--n-rules", "-n", type=int, default=1, help="Number of rules to generate (1-5).")
@click.option(
    "--provider",
    "-p",
    type=click.Choice(["anthropic", "openai", "local"], case_sensitive=False),
    default=None,
    help="Override the LLM provider for this run.",
)
@click.option(
    "--model",
    "-m",
    default=None,
    help="Override the local model (HF repo id or path) for this run. "
    "Only used with the local provider.",
)
def generate(
    technique: str | None,
    telemetry: str | None,
    description: str | None,
    output: str,
    n_rules: int,
    provider: str | None,
    model: str | None,
) -> None:
    """Generate Sigma detection rules using RAG + LLM.

    Run without flags for interactive mode.
    """
    inputs = [x for x in (technique, telemetry, description) if x is not None]

    # Interactive mode when no flags provided
    if len(inputs) == 0:
        input_text, provider, n_rules = _interactive_generate()
    elif len(inputs) != 1:
        console.print(
            "[bold red]x[/bold red] Provide exactly one of "
            "--technique, --telemetry, or --description."
        )
        sys.exit(1)
    else:
        if technique:
            input_text = _validate_technique_id(technique)
        elif telemetry:
            input_text = _read_telemetry_file(telemetry)
        else:
            if not description or not description.strip():
                console.print("[bold red]x[/bold red] Description cannot be empty.")
                sys.exit(1)
            input_text = description

    # Validate n_rules range from flag path
    if not 1 <= n_rules <= 5:
        console.print("[bold red]x[/bold red] --n-rules must be between 1 and 5.")
        sys.exit(1)

    # Pre-flight checks before doing any expensive work
    _check_knowledge_base()

    key_set, _, env_var = _check_api_key()
    if not key_set:
        _api_key_error(env_var)

    try:
        from sigmagen.generation.generator import SigmaGenGenerator

        console.rule("[bold blue]SigmaGen Rule Generation[/bold blue]")

        generator = SigmaGenGenerator(provider_override=provider, model_override=model)
        rules = generator.generate(input_text, n_rules=n_rules)

        # Display each rule
        output_dir = Path(output)
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            console.print(f"[bold red]x[/bold red] Cannot create output directory: {exc}")
            sys.exit(1)

        written_files: list[tuple[str, str, bool]] = []  # (filename, level, valid)

        for i, rule in enumerate(rules, 1):
            console.rule(f"[bold]Rule {i}[/bold]")

            # Syntax-highlighted YAML
            syntax = Syntax(rule.raw_yaml, "yaml", theme="monokai", line_numbers=True)
            console.print(syntax)

            title = rule.parsed.get("title", f"sigma_rule_{i}")
            level = rule.parsed.get("level", "unknown")

            if rule.valid:
                console.print("[bold green]Validation: PASSED[/bold green]")
                slug = _slugify(title)
                filepath = output_dir / f"{slug}.yml"
                counter = 1
                while filepath.exists():
                    filepath = output_dir / f"{slug}_{counter}.yml"
                    counter += 1
                try:
                    filepath.write_text(rule.raw_yaml, encoding="utf-8")
                except OSError as exc:
                    console.print(f"  [red]Failed to write {filepath.name}: {exc}[/red]")
                    written_files.append((title, level, False))
                    continue
                written_files.append((filepath.name, level, True))
            else:
                console.print("[bold red]Validation: FAILED[/bold red]")
                for err in rule.validation_errors:
                    console.print(f"  [red]- {err}[/red]")
                written_files.append((title, level, False))

        # Summary
        passed = sum(1 for *_, v in written_files if v)
        failed = len(written_files) - passed

        console.print()
        console.rule("[bold]Summary[/bold]")
        console.print(
            f"  {len(written_files)} rules generated  |  "
            f"[green]{passed} passed[/green]  |  "
            f"{'[red]' + str(failed) + ' failed[/red]' if failed else '[dim]0 failed[/dim]'}"
        )
        console.print(f"  Output: [cyan]{output_dir}/[/cyan]")
        for name, level, valid in written_files:
            mark = "[green]v[/green]" if valid else "[red]x[/red]"
            level_str = f"[dim][{level}][/dim]" if level else ""
            console.print(f"    {mark} {name}  {level_str}")
        console.print()

    except ValueError as exc:
        console.print(f"[bold red]x[/bold red] {exc}")
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]x[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# retrieve
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--query", "-q", required=True, help="Query text (technique ID or description).")
@click.option("--n-results", "-n", type=int, default=5, help="Number of results.")
def retrieve(query: str, n_results: int) -> None:
    """Query the knowledge base and display matching techniques and rules."""
    if not query.strip():
        console.print("[bold red]x[/bold red] Query cannot be empty.")
        sys.exit(1)
    try:
        from sigmagen.retrieval.retriever import SigmaGenRetriever

        retriever = SigmaGenRetriever()
        result = retriever.retrieve(query, n_results=n_results)

        console.print(f"\n[bold]Query:[/bold] {result.query}")
        console.print(f"[bold]Type:[/bold]  {result.query_type}\n")

        # ATT&CK techniques table
        if result.techniques:
            table = Table(title="ATT&CK Techniques")
            table.add_column("ID", style="cyan")
            table.add_column("Name", style="white")
            table.add_column("Tactics", style="yellow")
            table.add_column("Score", justify="right", style="green")

            for rt in result.techniques:
                table.add_row(
                    rt.technique.technique_id,
                    rt.technique.name,
                    ", ".join(rt.technique.tactics),
                    f"{rt.score:.3f}",
                )
            console.print(table)
        else:
            console.print("[yellow]No matching ATT&CK techniques found.[/yellow]")

        # Sigma rules table
        if result.sigma_rules:
            table = Table(title="Sigma Rules")
            table.add_column("Title", style="white", max_width=50)
            table.add_column("Level", style="magenta")
            table.add_column("Techniques", style="cyan")
            table.add_column("Score", justify="right", style="green")

            for rr in result.sigma_rules:
                table.add_row(
                    rr.rule.title,
                    rr.rule.level,
                    ", ".join(rr.rule.technique_ids) if rr.rule.technique_ids else "-",
                    f"{rr.score:.3f}",
                )
            console.print(table)
        else:
            console.print("[yellow]No matching Sigma rules found.[/yellow]")

    except ValueError as exc:
        console.print(f"[bold red]x[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("yaml_path", type=click.Path(exists=True))
def validate(yaml_path: str) -> None:
    """Validate a Sigma YAML rule file."""
    from sigmagen.validation.validator import validate_sigma_yaml, validate_with_sigma_cli

    path = Path(yaml_path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        console.print(f"[bold red]x[/bold red] File is not valid UTF-8: {yaml_path}")
        sys.exit(1)
    except OSError as exc:
        console.print(f"[bold red]x[/bold red] Cannot read file: {exc}")
        sys.exit(1)

    console.rule(f"[bold blue]Validating {path.name}[/bold blue]")

    # Built-in validation
    result = validate_sigma_yaml(text)

    # Also try sigma-cli
    cli_result = validate_with_sigma_cli(path)
    result.merge(cli_result)

    # Display results
    if result.errors:
        console.print("[bold red]ERRORS:[/bold red]")
        for err in result.errors:
            console.print(f"  [red]- {err}[/red]")

    if result.warnings:
        console.print("[bold yellow]WARNINGS:[/bold yellow]")
        for warn in result.warnings:
            console.print(f"  [yellow]- {warn}[/yellow]")

    if result.valid and not result.errors:
        console.print("[bold green]Validation PASSED[/bold green]")
    else:
        console.print("[bold red]Validation FAILED[/bold red]")
        sys.exit(1)


# ---------------------------------------------------------------------------
# serve
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--host", default="0.0.0.0", help="Bind address.")
@click.option("--port", default=8000, type=int, help="Port to listen on.")
def serve(host: str, port: int) -> None:
    """Start the SigmaGen REST API server."""
    import uvicorn

    console.print(
        f"[bold blue]Starting SigmaGen API server on {host}:{port}[/bold blue]\n"
        f"  Docs: http://{host}:{port}/docs"
    )
    uvicorn.run("sigmagen.api.app:app", host=host, port=port, reload=False)


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------


@cli.command()
def status() -> None:
    """Show knowledge base status and configuration at a glance."""
    from sigmagen import __version__
    from sigmagen.config import (
        ANTHROPIC_MODEL,
        EMBEDDING_MODEL,
        LOCAL_MODEL,
        OPENAI_MODEL,
    )
    from sigmagen.embeddings.pipeline import get_collection_stats

    console.print(f"\n[bold]SigmaGen[/bold] v{__version__}")
    console.rule()

    # Knowledge base table
    stats = get_collection_stats()
    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("Knowledge Base", style="white")
    table.add_column("Documents", justify="right", style="cyan")
    table.add_column("Status", style="bold")

    for name, count in stats.items():
        mark = "[green]v Ready[/green]" if count > 0 else "[red]x Empty[/red]"
        table.add_row(name, str(count), mark)

    console.print(table)
    console.print()

    # LLM config
    key_set, provider, env_var = _check_api_key()
    if provider == "local":
        model = LOCAL_MODEL
    elif provider == "anthropic":
        model = ANTHROPIC_MODEL
    else:
        model = OPENAI_MODEL
    key_mark = "[green]v Set[/green]" if key_set else "[red]x NOT SET[/red]"

    config_table = Table(show_header=False, box=None, pad_edge=False)
    config_table.add_column("Key", style="dim")
    config_table.add_column("Value")
    config_table.add_row("LLM Provider", f"[cyan]{provider}[/cyan]")
    config_table.add_row("API Key", "[dim]n/a (local)[/dim]" if provider == "local" else key_mark)
    config_table.add_row("Model", f"[cyan]{model}[/cyan]")
    config_table.add_row("Embedding Model", f"[cyan]{EMBEDDING_MODEL}[/cyan]")
    console.print(config_table)

    console.rule()

    # Actionable hint
    all_ready = all(v > 0 for v in stats.values())
    if not all_ready:
        console.print("[yellow]Run:[/yellow] sigmagen init")
    elif not key_set:
        console.print(f"[yellow]Add {env_var} to .env to enable generation.[/yellow]")
    else:
        console.print("[green]Ready to generate.[/green] Run: sigmagen generate --technique T1059.001")
    console.print()


# ---------------------------------------------------------------------------
# setup-shell  — enable tab completion
# ---------------------------------------------------------------------------

_SHELL_INSTRUCTIONS = {
    "bash": (
        'Add to [cyan]~/.bashrc[/cyan]:\n\n'
        '  [bold]eval "$(_SIGMAGEN_COMPLETE=bash_source sigmagen)"[/bold]'
    ),
    "zsh": (
        'Add to [cyan]~/.zshrc[/cyan]:\n\n'
        '  [bold]eval "$(_SIGMAGEN_COMPLETE=zsh_source sigmagen)"[/bold]'
    ),
    "fish": (
        'Run once:\n\n'
        '  [bold]_SIGMAGEN_COMPLETE=fish_source sigmagen | source[/bold]\n\n'
        'Or save to [cyan]~/.config/fish/completions/sigmagen.fish[/cyan]:\n\n'
        '  [bold]_SIGMAGEN_COMPLETE=fish_source sigmagen > ~/.config/fish/completions/sigmagen.fish[/bold]'
    ),
    "powershell": (
        'PowerShell does not support Click\'s built-in completion natively.\n'
        'For basic subcommand completion, add this to your [cyan]$PROFILE[/cyan]:\n\n'
        '  [bold]Register-ArgumentCompleter -Native -CommandName sigmagen -ScriptBlock {\n'
        '    param($wordToComplete, $commandAst, $cursorPosition)\n'
        '    $env:_SIGMAGEN_COMPLETE = "powershell_source"\n'
        '    sigmagen | ForEach-Object {\n'
        '      [System.Management.Automation.CompletionResult]::new($_, $_, "ParameterValue", $_)\n'
        '    }\n'
        '    Remove-Item Env:_SIGMAGEN_COMPLETE\n'
        '  }[/bold]'
    ),
}


@cli.command("setup-shell")
@click.argument(
    "shell",
    required=False,
    default=None,
    type=click.Choice(["bash", "zsh", "fish", "powershell"], case_sensitive=False),
)
def setup_shell(shell: str | None) -> None:
    """Show instructions to enable tab completion for your shell.

    Supports bash, zsh, fish, and powershell.
    """
    if shell is None:
        # Auto-detect or list all
        import os

        current = os.environ.get("SHELL", "")
        if "zsh" in current:
            shell = "zsh"
        elif "fish" in current:
            shell = "fish"
        elif "bash" in current:
            shell = "bash"
        else:
            # Windows default
            shell = "powershell"

    console.print(f"\n[bold]Shell completion for {shell}[/bold]\n")
    console.print(_SHELL_INSTRUCTIONS[shell])
    console.print(
        "\n[dim]After adding the line, restart your shell or source the config file.\n"
        "Then type [/dim][cyan]sigmagen generate --technique T<TAB>[/cyan][dim] to see it work.[/dim]\n"
    )
    console.print(
        "[dim]Completions include all ATT&CK technique IDs from your knowledge base.\n"
        "Run [/dim][cyan]sigmagen ingest all[/cyan][dim] first if you haven't already.[/dim]\n"
    )

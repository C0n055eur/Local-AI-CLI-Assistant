"""
local-ai CLI
-------------
Entry point for all user-facing commands.

Commands
  ingest      Load events from JSON, classify, route, extract, and store.
  search      Full-text search across extracted memories.
  list        Display all stored memories.
  route       Show the routing verdict for a given query or text.
  status      Display storage statistics.
  wipe        Securely delete stored data (with optional time window).
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from local_ai.classifier import classify
from local_ai.crypto import encrypt
from local_ai.extractor import extract_cloud, extract_local
from local_ai.ingestion import load_events
from local_ai.router import load_settings
from local_ai.router import route as compute_route
from local_ai.search import search as do_search
from local_ai.storage import (
    delete_memories_before,
    delete_raw_events_before,
    get_all_memories,
    get_stats,
    init_storage,
    store_memory,
    store_raw_event,
    wipe_all,
)

console = Console()

_SENSITIVITY_COLOURS = {
    "secret":       "bold red",
    "confidential": "bold yellow",
    "personal":     "bold magenta",
    "public":       "bold green",
}


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------

@click.group()
def cli() -> None:
    """local-ai — Privacy-first local AI memory assistant."""


# ---------------------------------------------------------------------------
# ingest
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("file_path", default="mock_events.json")
@click.option(
    "--settings", "settings_path", default="settings.json",
    show_default=True, help="Path to settings.json",
)
def ingest(file_path: str, settings_path: str) -> None:
    """Ingest events from FILE_PATH, extract memories, and store locally."""
    init_storage()
    settings = load_settings(settings_path)

    console.print(f"\n[bold cyan]local-ai › ingest[/]  [dim]{file_path}[/]\n")

    try:
        events = load_events(file_path)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Error:[/] {exc}")
        raise SystemExit(1)

    console.print(f"Loaded [bold]{len(events)}[/] event(s)\n")

    for idx, event in enumerate(events, start=1):
        _process_event(idx, event, settings)

    console.print(
        f"\n[bold green]✓ Done[/] — {len(events)} event(s) ingested and stored.\n"
    )


def _process_event(
    idx: int,
    event: Dict[str, Any],
    settings: Dict[str, Any],
) -> None:
    console.rule(
        f"[bold]Event {idx}[/]  type=[cyan]{event['type']}[/]  "
        f"app=[cyan]{event['app']}[/]"
    )

    # 1. Classify (always local — never network)
    sensitivity, reason = classify(event["content"])
    col = _SENSITIVITY_COLOURS.get(sensitivity, "white")
    console.print(f"  Sensitivity : [{col}]{sensitivity.upper()}[/]  {reason}")

    # 2. Route
    verdict = compute_route(sensitivity, settings)
    path_col = "green" if verdict["path"] == "cloud_ai" else "blue"
    console.print(
        f"  Route       : [{path_col}]{verdict['path']}[/]  {verdict['reason']}"
    )

    # 3. Extract memory
    memory = _extract(event, sensitivity, verdict["path"])
    console.print(
        f"  Extraction  : [dim]{memory['extraction_method']}[/]  ✓"
    )

    # 4. Persist (raw content encrypted; memory stored in plaintext)
    encrypted_blob = encrypt(event["content"])
    raw_id = store_raw_event(event, sensitivity, encrypted_blob)
    store_memory(memory, raw_id, event["timestamp"], reason)

    console.print(f"  Stored      : raw_event_id={raw_id}\n")


def _extract(
    event: Dict[str, Any],
    sensitivity: str,
    path: str,
) -> Dict[str, Any]:
    if path == "cloud_ai":
        try:
            return extract_cloud(event, sensitivity)
        except Exception as exc:
            console.print(
                f"  [yellow]⚠ Cloud extraction failed ({exc}); "
                "falling back to local extractor.[/]"
            )
    return extract_local(event, sensitivity)


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("query")
def search(query: str) -> None:
    """Search extracted memories by keyword or phrase."""
    init_storage()
    console.print(f"\n[bold cyan]local-ai › search[/]  [yellow]{query!r}[/]\n")

    results = do_search(query)
    if not results:
        console.print("[dim]No memories matched your query.[/]\n")
        return

    for mem in results:
        _render_memory(mem)

    console.print(f"[dim]{len(results)} result(s)[/]\n")


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------

@cli.command(name="list")
def list_memories() -> None:
    """List all stored memories."""
    init_storage()
    memories = get_all_memories()
    if not memories:
        console.print(
            "[dim]No memories stored yet. Run 'local-ai ingest' first.[/]"
        )
        return

    console.print(f"\n[bold cyan]local-ai › list[/]  ({len(memories)} total)\n")
    for mem in memories:
        _render_memory(mem)


# ---------------------------------------------------------------------------
# route
# ---------------------------------------------------------------------------

@cli.command(name="route")
@click.argument("query")
@click.option(
    "--settings", "settings_path", default="settings.json",
    show_default=True,
)
def route_cmd(query: str, settings_path: str) -> None:
    """Show the routing verdict for QUERY based on active settings."""
    settings = load_settings(settings_path)
    sensitivity, reason = classify(query)
    verdict = compute_route(sensitivity, settings)

    output = {
        "query":              query,
        "detected_sensitivity": sensitivity,
        "sensitivity_reason": reason,
        "routing_verdict":    verdict,
    }
    console.print_json(json.dumps(output, indent=2))


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@cli.command()
def status() -> None:
    """Display storage statistics."""
    init_storage()
    stats = get_stats()

    table = Table(title="local-ai  Storage Status", show_header=True)
    table.add_column("", style="cyan", no_wrap=True)
    table.add_column("", style="white")

    table.add_row("Raw events",    str(stats["raw_events"]))
    table.add_row("Memories",      str(stats["memories"]))
    table.add_row("Data directory", stats["data_dir"])

    console.print(table)


# ---------------------------------------------------------------------------
# wipe
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--hours", type=int, default=None, help="Delete data from the last N hours.")
@click.option("--all",  "wipe_everything", is_flag=True, help="Wipe all stored data.")
@click.confirmation_option(prompt="This permanently deletes data. Continue?")
def wipe(hours: int | None, wipe_everything: bool) -> None:
    """Securely delete stored data."""
    init_storage()

    if wipe_everything:
        wipe_all()
        console.print("[bold red]All data wiped.[/]")
        return

    if hours is not None:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        n_raw = delete_raw_events_before(cutoff)
        n_mem = delete_memories_before(cutoff)
        console.print(
            f"[yellow]Deleted {n_raw} raw event(s) and {n_mem} memory(s) "
            f"from the last {hours} hour(s).[/]"
        )
        return

    console.print("[dim]No action taken. Use --hours N or --all.[/]")


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------

def _render_memory(mem: Dict[str, Any]) -> None:
    sensitivity = mem.get("sensitivity", "public")
    col         = _SENSITIVITY_COLOURS.get(sensitivity, "white")

    body = Text()
    body.append("Summary  : ", style="bold")
    body.append(f"{mem.get('summary', '—')}\n")
    body.append("People   : ", style="bold")
    body.append(f"{', '.join(mem.get('people',   [])) or '—'}\n")
    body.append("Projects : ", style="bold")
    body.append(f"{', '.join(mem.get('projects', [])) or '—'}\n")
    body.append("Topics   : ", style="bold")
    body.append(f"{', '.join(mem.get('topics',   [])) or '—'}\n")
    body.append("Method   : ", style="bold")
    body.append(f"{mem.get('extraction_method', 'local')}\n")
    body.append("Sensitivity Reason: ", style="bold")
    body.append(f"{mem.get('sensitivity_reason', 'local')}\n")
    body.append("Timestamp: ", style="bold")
    body.append(str(mem.get("event_timestamp", "")))

    console.print(Panel(
        body,
        title=f"[{col}][{sensitivity.upper()}][/]  Memory #{mem.get('id')}",
        border_style=sensitivity == "secret" and "red" or
                     sensitivity == "confidential" and "yellow" or
                     sensitivity == "personal" and "magenta" or "green",
    ))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    cli()


if __name__ == "__main__":
    main()

"""Command-line interface of the agentic harness.

    vulnagent ask "which internet-facing servers have a P1 finding?"
    vulnagent tools
    vulnagent scenarios --all
    vulnagent logs <run_id>
    vulnagent report

Three ways to reach the MCP server, chosen with ``--mcp``:

``stdio`` (default)
    Spawns the server as a child process. Nothing listens on the network. This is the
    deployment used for a single operator at a console.
``inproc``
    Runs the server inside the harness process over an in-memory transport. Fastest for
    the test suite; no process boundary, so not representative of production.
``<url>``
    Streamable HTTP against a remote server, which is the EC2 topology.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import typer
from mcp import Client, StdioServerParameters
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from vulnagent.config import get_settings
from vulnagent.harness.confirmation import build_policy
from vulnagent.harness.loop import AgentLoop, LoopConfig
from vulnagent.harness.providers.base import build_provider

app = typer.Typer(
    add_completion=False,
    help="Agentic harness for risk-based vulnerability management over MCP.",
)
console = Console()


# --------------------------------------------------------------------------------------
# Wiring
# --------------------------------------------------------------------------------------


@asynccontextmanager
async def mcp_client(target: str):
    """Open an MCP client against ``stdio``, ``inproc`` or a URL."""
    if target == "inproc":
        from vulnagent.mcp_server.server import build_server

        async with Client(build_server()) as client:
            yield client
        return

    if target == "stdio":
        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vulnagent.mcp_server.server", "--transport", "stdio"],
            env=env,
        )
        async with Client(params) as client:
            yield client
        return

    async with Client(target) as client:
        yield client


def _engine_version() -> str:
    from vulnagent.risk.engine import ENGINE_VERSION

    return ENGINE_VERSION


def make_provider(provider: str | None, model: str | None):
    settings = get_settings().harness
    price = None
    if settings.price_prompt is not None or settings.price_completion is not None:
        price = (settings.price_prompt or 0.0, settings.price_completion or 0.0)
    return build_provider(
        provider or settings.provider,
        model or settings.model,
        base_url=settings.base_url,
        api_key=settings.api_key,
        temperature=settings.temperature,
        timeout=settings.request_timeout_s,
        price_per_mtok=price,
        max_tokens=settings.max_tokens,
    )


def make_loop(client, provider, *, auto_approve: bool, max_iterations: int | None = None):
    settings = get_settings()
    config = LoopConfig(
        max_iterations=max_iterations or settings.harness.max_iterations,
        max_total_tokens=settings.harness.max_total_tokens,
        max_tool_errors=settings.harness.max_tool_errors,
    )
    policy = build_policy(
        "auto" if (auto_approve or settings.harness.auto_approve) else "interactive",
        console=console,
    )
    return AgentLoop(
        client=client,
        provider=provider,
        confirmation=policy,
        log_dir=settings.log_dir,
        config=config,
    )


# --------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------


@app.command()
def ask(
    request: str = typer.Argument(..., help="What you want the agent to do, in plain language."),
    mcp: str = typer.Option("stdio", help="stdio | inproc | http(s) URL of the MCP server."),
    provider: str | None = typer.Option(None, help="Override LLM_PROVIDER."),
    model: str | None = typer.Option(None, help="Override LLM_MODEL."),
    auto_approve: bool = typer.Option(
        False, "--auto-approve", help="Skip confirmations. Never use against production."
    ),
    max_iterations: int | None = typer.Option(None, help="Override the iteration ceiling."),
    show_trace: bool = typer.Option(False, "--trace", help="Print every step as it happens."),
) -> None:
    """Run one agent task."""

    async def _run() -> None:
        llm = make_provider(provider, model)
        console.print(
            f"[dim]model: {llm.name} / {llm.model}   mcp: {mcp}[/dim]"
        )
        async with mcp_client(mcp) as client:
            loop = make_loop(
                client, llm, auto_approve=auto_approve, max_iterations=max_iterations
            )
            result = await loop.run(request)

        if show_trace:
            _print_trace(result.log_path)

        console.print(
            Panel(
                result.final_answer or "(no answer)",
                title=f"stop: {result.stop_reason.value}",
                border_style="green" if result.succeeded else "yellow",
            )
        )
        usage = result.usage
        console.print(
            f"[dim]iterations {result.iterations} | tool calls {result.tool_calls} "
            f"({result.tool_errors} errors) | tokens {usage['total_tokens']} "
            f"(in {usage['prompt_tokens']} / out {usage['completion_tokens']}) | "
            f"est. ${usage['estimated_cost_usd']:.6f} | log {result.log_path.name}[/dim]"
        )

    asyncio.run(_run())


@app.command()
def tools(
    mcp: str = typer.Option("stdio", help="stdio | inproc | http(s) URL."),
    as_json: bool = typer.Option(False, "--json", help="Dump the full schemas."),
) -> None:
    """List the tools the MCP server publishes."""

    async def _run() -> None:
        async with mcp_client(mcp) as client:
            listing = await client.list_tools()
            if as_json:
                console.print_json(
                    json.dumps(
                        [
                            {
                                "name": t.name,
                                "description": t.description,
                                "input_schema": t.input_schema,
                                "output_schema": t.output_schema,
                                "annotations": t.annotations.model_dump()
                                if t.annotations
                                else None,
                            }
                            for t in listing.tools
                        ],
                        default=str,
                    )
                )
                return

            table = Table(title=f"{len(listing.tools)} MCP tools", show_lines=False)
            table.add_column("tool", style="cyan")
            table.add_column("effect")
            table.add_column("confirm")
            table.add_column("description")
            for tool in listing.tools:
                ann = tool.annotations
                if ann and ann.read_only_hint:
                    effect, confirm = "read", "no"
                elif ann and ann.destructive_hint:
                    effect = "host" if ann.open_world_hint else "database"
                    confirm = "YES"
                else:
                    effect, confirm = "database", "no"
                first = (tool.description or "").strip().split(". ")[0]
                table.add_row(tool.name, effect, confirm, first[:70])
            console.print(table)

    asyncio.run(_run())


@app.command()
def health(mcp: str = typer.Option("inproc", help="stdio | inproc | http(s) URL.")) -> None:
    """Report whether the scanner feed and the remediation back-end are reachable."""
    from vulnagent.mcp_server.context import get_context

    console.print_json(json.dumps(get_context().health(), default=str, indent=2))


@app.command()
def models(
    provider: str | None = typer.Option(None, help="Override LLM_PROVIDER."),
) -> None:
    """List the models the configured credentials can actually reach.

    A retired model identifier returns HTTP 404, which looks exactly like a rejected
    key until you check. Vendors retire them without notice, so check here first.
    """
    from vulnagent.harness.providers.base import LLMError

    llm = make_provider(provider, "unused")
    try:
        available = llm.list_models()
    except LLMError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc

    if not available:
        console.print(f"[yellow]{llm.name} does not expose a model list[/yellow]")
        return

    configured = get_settings().harness.model
    table = Table(title=f"{len(available)} models reachable with these credentials")
    table.add_column("model id", style="cyan")
    table.add_column("")
    for name in available:
        table.add_row(name, "<- LLM_MODEL" if name == configured else "")
    console.print(table)
    if configured not in available:
        console.print(
            f"[yellow]LLM_MODEL is '{configured}', which is not in the list: "
            "a call would fail with HTTP 404.[/yellow]"
        )


@app.command()
def seed(
    reset: bool = typer.Option(
        False, "--reset", help="Empty the business tables; the agent run history is kept."
    ),
    recreate_schema: bool = typer.Option(
        False,
        "--recreate-schema",
        help="Drop every table first. Needed after a change to the data model, since the "
        "project has no migration tool.",
    ),
) -> None:
    """Populate the information system with the synthetic dataset."""
    from vulnagent.sidb.database import drop_schema
    from vulnagent.sidb.seed import seed as run_seed

    if recreate_schema:
        drop_schema()
    summary = run_seed(reset=reset or recreate_schema)
    table = Table(title="seed")
    table.add_column("entity")
    table.add_column("count", justify="right")
    for key, value in summary.items():
        table.add_row(key, str(value))
    console.print(table)


@app.command()
def scenarios(
    scenario_id: str | None = typer.Option(None, "--id", help="Run a single scenario."),
    mcp: str = typer.Option("inproc", help="stdio | inproc | http(s) URL."),
    provider: str | None = typer.Option(
        None, help="Default 'scripted' for a deterministic run; pass ollama for a real model."
    ),
    model: str | None = typer.Option(None),
    out: Path | None = typer.Option(None, help="Write the result table as JSON."),
    delay: float = typer.Option(
        0.0,
        "--delay",
        help="Seconds to wait between scenarios. Use it against a rate-limited free "
        "tier: --delay 5 paces a 15-scenario campaign over about two minutes.",
    ),
    price_per_mtok: str | None = typer.Option(
        None,
        help="Price the measured tokens as 'prompt,completion' USD per million, e.g. "
        "'0.15,0.60'. Lets a deterministic run produce the cost table of a paid model.",
    ),
) -> None:
    """Run the functional test scenarios and report expected against obtained."""
    from vulnagent.harness.scenarios import run_scenarios

    price = None
    if price_per_mtok:
        prompt_price, _, completion_price = price_per_mtok.partition(",")
        price = (float(prompt_price), float(completion_price or prompt_price))

    results = asyncio.run(
        run_scenarios(
            scenario_id=scenario_id, mcp_target=mcp, provider=provider, model=model,
            console=console, price_per_mtok=price, delay_s=delay,
        )
    )
    if out:
        # The token and cost figures below are meaningless without knowing which model
        # produced them and which SDK built the tool schemas: a different model tokenises
        # differently, and an SDK upgrade once moved the campaign total by 9% with no
        # change to the code. Record the provenance next to the numbers, always.
        import importlib.metadata as _md

        # When --provider is omitted the runner uses the scripted provider, NOT the
        # one in the environment. Recording the configured provider here would label
        # the figures with a model that never ran: worse than no attribution.
        settings = get_settings().harness
        real = provider is not None and provider != "scripted"
        envelope = {
            "provider": provider if real else "scripted",
            "model": (model or settings.model) if real else "n/a (deterministic script)",
            "mcp_sdk_version": _md.version("mcp"),
            "engine_version": _engine_version(),
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "price_per_mtok": list(price) if price else None,
            "scenarios": results,
        }
        out.write_text(json.dumps(envelope, indent=2, default=str), encoding="utf-8")
        console.print(f"[dim]written to {out}[/dim]")


@app.command()
def logs(
    run: str = typer.Argument(..., help="Run id, or the name of a file under logs/."),
) -> None:
    """Replay a structured log."""
    settings = get_settings()
    candidates = sorted(settings.log_dir.glob(f"*{run}*.jsonl"))
    if not candidates:
        console.print(f"[red]no log matching '{run}' under {settings.log_dir}[/red]")
        raise typer.Exit(1)
    _print_trace(candidates[-1])


@app.command()
def report() -> None:
    """Aggregate cost and reliability across the runs stored in the database."""
    from sqlalchemy import select

    from vulnagent.sidb.database import session_scope
    from vulnagent.sidb.models import AgentRun

    with session_scope() as session:
        runs = list(session.scalars(select(AgentRun).order_by(AgentRun.started_at)).all())

    if not runs:
        console.print("[yellow]no runs recorded yet[/yellow]")
        return

    table = Table(title=f"{len(runs)} agent runs")
    for column in ("scenario", "model", "iter", "tools", "err", "tokens", "USD", "stop"):
        table.add_column(column, justify="right" if column != "scenario" else "left")
    for run in runs:
        table.add_row(
            run.scenario_id or run.run_id[:8],
            f"{run.model_provider}/{run.model_name}",
            str(run.iterations),
            str(run.tool_calls),
            str(run.tool_errors),
            str(run.total_tokens),
            f"{run.estimated_cost_usd:.6f}",
            run.stop_reason or "-",
        )
    console.print(table)

    total_tokens = sum(r.total_tokens for r in runs)
    total_cost = sum(r.estimated_cost_usd for r in runs)
    console.print(
        f"[bold]total[/bold] {total_tokens} tokens, ${total_cost:.6f}, "
        f"mean {total_tokens // len(runs)} tokens per run"
    )


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _print_trace(path: Path) -> None:
    colours = {
        "llm_request": "dim",
        "llm_response": "cyan",
        "tool_call": "yellow",
        "tool_result": "green",
        "confirmation": "magenta",
        "error": "red",
        "run_start": "bold",
        "run_end": "bold",
    }
    console.print(f"[dim]{path}[/dim]")
    for line in path.read_text(encoding="utf-8").splitlines():
        record: dict[str, Any] = json.loads(line)
        event = record.get("event", "?")
        style = colours.get(event, "white")
        # The detail carries tool names, JSON and error text in square brackets, which
        # Rich would read as style markup and silently swallow: `calls=[cmdb_get_asset]`
        # printed as `calls=`. Escape it instead of turning markup off, so the event
        # name keeps its colour.
        console.print(f"[{style}]{event:<14}[/{style}] {escape(_describe(record))}")


def _describe(record: dict[str, Any]) -> str:
    event = record.get("event")
    if event == "run_start":
        return f"{record.get('provider')}/{record.get('model')}  <{record.get('user_request')}>"
    if event == "llm_request":
        return f"iter {record.get('iteration')}  messages={record.get('messages')}"
    if event == "llm_response":
        calls = ", ".join(c["name"] for c in record.get("tool_calls") or []) or "-"
        text = (record.get("text") or "")[:90]
        return (
            f"iter {record.get('iteration')}  calls=[{calls}]  "
            f"tok={record.get('prompt_tokens')}+{record.get('completion_tokens')}  {text}"
        )
    if event == "tool_call":
        return f"{record.get('tool')}  {json.dumps(record.get('arguments'), default=str)[:140]}"
    if event == "tool_result":
        flag = "ERROR " if record.get("is_error") else ""
        return f"{record.get('tool')}  {flag}{(record.get('result') or '')[:150]}"
    if event == "confirmation":
        return f"{record.get('tool')}  -> {record.get('outcome')}  ({record.get('reason')})"
    if event == "error":
        return f"{record.get('error_type')}: {record.get('message')}"
    if event == "run_end":
        return (
            f"stop={record.get('stop_reason')}  iterations={record.get('iterations')}  "
            f"tools={record.get('tool_calls')}/{record.get('tool_errors')}err  "
            f"tokens={record.get('total_tokens')}  ${record.get('estimated_cost_usd')}"
        )
    return json.dumps(record, default=str)[:200]


if __name__ == "__main__":
    app()

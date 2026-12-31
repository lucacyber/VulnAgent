"""Functional test runner for the scenario set.

Each scenario carries a request in plain language, an expected outcome and - for the
deterministic provider - the script the model is to follow. The runner executes it,
collects what actually happened, and reports expected against obtained in the form the
Project Work report needs.

What is actually asserted is worth being precise about. With the scripted provider the
final text is authored by the scenario, so checking the wording of the answer would
prove nothing. The assertions therefore target what the *harness* decides and what the
*information system* records: which tools were called, which errors were classified and
how, what the confirmation gate returned, which stop condition fired, and the state of
the database afterwards. Those are properties of the code under test, not of the model.

Run the same suite with ``--provider ollama`` to measure the model instead: the
requests and the expectations do not change, only who chooses the tool calls.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.table import Table

from vulnagent.config import get_settings
from vulnagent.harness.confirmation import ScriptedPolicy
from vulnagent.harness.loop import AgentLoop, LoopConfig
from vulnagent.harness.providers.base import build_provider
from vulnagent.harness.providers.scripted import ScriptedProvider

SCENARIO_FILE = (
    Path(__file__).resolve().parents[3] / "tests" / "scenarios" / "scenarios.yaml"
)


# --------------------------------------------------------------------------------------
# Placeholder resolution
# --------------------------------------------------------------------------------------


def _resolve_placeholder(token: str) -> Any:
    """Turn ``$finding:host:cve`` and friends into the id the seeded database assigned."""
    from sqlalchemy import select

    from vulnagent.sidb.database import session_scope
    from vulnagent.sidb.models import Asset, Finding, ShieldCatalogEntry, Vulnerability

    kind, _, rest = token[1:].partition(":")
    parts = rest.split(":")
    with session_scope() as session:
        if kind == "finding":
            hostname, cve = parts[0], parts[1]
            row = session.scalars(
                select(Finding)
                .join(Asset)
                .join(Vulnerability)
                .where(Asset.hostname == hostname, Vulnerability.cve_id == cve.upper())
            ).first()
            if row is None:
                raise LookupError(f"no finding for {hostname} / {cve}")
            return row.finding_id
        if kind == "shield":
            cve, os_family = parts[0], parts[1]
            row = session.scalars(
                select(ShieldCatalogEntry).where(
                    ShieldCatalogEntry.cve_id == cve.upper(),
                    ShieldCatalogEntry.target_os_family.ilike(f"%{os_family}%"),
                )
            ).first()
            if row is None:
                raise LookupError(f"no shield for {cve} / {os_family}")
            return row.shield_id
        if kind == "asset":
            row = session.scalars(select(Asset).where(Asset.hostname == parts[0])).first()
            if row is None:
                raise LookupError(f"no asset {parts[0]}")
            return row.asset_id
    raise LookupError(f"unknown placeholder kind '{kind}'")


def resolve(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("$"):
        return _resolve_placeholder(value)
    if isinstance(value, dict):
        return {k: resolve(v) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v) for v in value]
    return value


# --------------------------------------------------------------------------------------
# Database assertions
# --------------------------------------------------------------------------------------


def _check_db(check: dict[str, Any]) -> tuple[bool, str]:
    from sqlalchemy import select

    from vulnagent.sidb.database import session_scope
    from vulnagent.sidb.models import Asset, Finding, RemediationAction, Vulnerability

    kind = check["type"]
    with session_scope() as session:
        finding = session.scalars(
            select(Finding)
            .join(Asset)
            .join(Vulnerability)
            .where(
                Asset.hostname == check["hostname"],
                Vulnerability.cve_id == check["cve"].upper(),
            )
        ).first()
        if finding is None:
            return False, f"{check['hostname']}/{check['cve']}: finding not found"

        if kind == "finding_state":
            actual = finding.state.value
            return actual == check["state"], f"state={actual} (expected {check['state']})"

        actions = list(
            session.scalars(
                select(RemediationAction).where(
                    RemediationAction.finding_id == finding.finding_id
                )
            ).all()
        )
        if kind == "no_action_for":
            return not actions, (
                "no remediation action" if not actions else f"{len(actions)} action(s) created"
            )
        if kind == "action_exists":
            for action in actions:
                if action.action_type.value == check["action_type"] and (
                    "status" not in check or action.status.value == check["status"]
                ):
                    return True, f"action {action.action_id} {action.action_type.value}/{action.status.value}"
            found = ", ".join(f"{a.action_type.value}/{a.status.value}" for a in actions) or "none"
            return False, f"expected {check['action_type']}/{check.get('status')}, found {found}"
    return False, f"unknown check '{kind}'"


# --------------------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------------------


def load_scenarios(path: Path | None = None) -> list[dict[str, Any]]:
    return yaml.safe_load((path or SCENARIO_FILE).read_text(encoding="utf-8"))


def _apply_setup(setup: dict[str, Any] | None) -> list[str]:
    """Prepare the world for a scenario. Returns the env keys it set, to undo later."""
    touched: list[str] = []
    if not setup:
        return touched
    if setup.get("reset_db"):
        from vulnagent.sidb.seed import seed

        seed(reset=True)
    for key, value in (setup.get("env") or {}).items():
        os.environ[key] = str(value)
        touched.append(key)
    return touched


def _evaluate(scenario: dict[str, Any], result, called: list[str], error_types: list[str]):
    expected = scenario.get("expected", {}) or {}
    checks: list[tuple[str, bool, str]] = []

    if "stop_reason" in expected:
        ok = result.stop_reason.value == expected["stop_reason"]
        checks.append(("stop_reason", ok, f"{result.stop_reason.value}"))

    for name in expected.get("must_call", []):
        checks.append((f"calls {name}", name in called, ", ".join(called) or "none"))

    for name in expected.get("must_not_call", []):
        checks.append((f"never calls {name}", name not in called, ", ".join(called) or "none"))

    for expected_error in expected.get("expected_error_types", []):
        checks.append(
            (
                f"error {expected_error}",
                expected_error in error_types,
                ", ".join(error_types) or "none",
            )
        )

    if "max_tool_errors" in expected:
        ok = result.tool_errors <= expected["max_tool_errors"]
        checks.append(("tool errors within budget", ok, str(result.tool_errors)))

    if "min_tool_errors" in expected:
        ok = result.tool_errors >= expected["min_tool_errors"]
        checks.append(("tool errors observed", ok, str(result.tool_errors)))

    expected_outcomes = expected.get("confirmation_outcomes")
    if expected_outcomes is not None:
        actual = [c["outcome"] for c in result.confirmations]
        checks.append(("confirmations", actual == expected_outcomes, ", ".join(actual) or "none"))

    for check in expected.get("assert_db", []):
        ok, detail = _check_db(check)
        checks.append((f"db {check['type']}", ok, detail))

    return checks


def _read_log(path: Path) -> tuple[list[str], list[str]]:
    """Extract the tools actually called and the error types actually classified."""
    called: list[str] = []
    error_types: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("event") == "tool_call":
            called.append(record["tool"])
        elif record.get("event") == "tool_result" and record.get("is_error"):
            marker = (record.get("result") or "").split("[reason=", 1)
            error_types.append(
                marker[1].split("]", 1)[0] if len(marker) > 1 else record.get("error_type", "?")
            )
        elif record.get("event") == "tool_result" and record.get("error_type") == "validation":
            marker = (record.get("result") or "").split("[reason=", 1)
            if len(marker) > 1:
                error_types.append(marker[1].split("]", 1)[0])
    return called, error_types


async def run_scenarios(
    *,
    scenario_id: str | None = None,
    mcp_target: str = "inproc",
    provider: str | None = None,
    model: str | None = None,
    console: Console | None = None,
    path: Path | None = None,
    price_per_mtok: tuple[float, float] | None = None,
    delay_s: float = 0.0,
) -> list[dict[str, Any]]:
    from vulnagent.harness.cli import mcp_client  # late import: avoids a cycle

    console = console or Console()
    settings = get_settings()
    scenarios = load_scenarios(path)
    if scenario_id:
        scenarios = [s for s in scenarios if s["id"] == scenario_id]
        if not scenarios:
            raise SystemExit(f"no scenario with id {scenario_id}")

    use_real_model = provider is not None and provider != "scripted"
    results: list[dict[str, Any]] = []

    for index, scenario in enumerate(scenarios):
        # A free-tier endpoint meters requests per minute, and fifteen scenarios back to
        # back will trip it. The provider waits out a 429 on its own; this spaces the
        # scenarios so it rarely has to.
        if delay_s and index:
            time.sleep(delay_s)
        touched = _apply_setup(scenario.get("setup"))
        try:
            script = [
                {**step, "arguments": resolve(step.get("arguments") or {})}
                for step in (scenario.get("script") or [])
            ]
            llm = (
                build_provider(
                    provider,
                    model or settings.harness.model,
                    base_url=settings.harness.base_url,
                    api_key=settings.harness.api_key,
                    temperature=0.0,
                )
                if use_real_model
                else ScriptedProvider("scripted-v1", script=script)
            )
            if price_per_mtok is not None:
                llm.price_per_mtok = price_per_mtok
            policy = ScriptedPolicy(scenario.get("confirmations") or [], default=False)

            async with mcp_client(mcp_target) as client:
                loop = AgentLoop(
                    client=client,
                    provider=llm,
                    confirmation=policy,
                    log_dir=settings.log_dir,
                    config=LoopConfig(
                        max_iterations=scenario.get("max_iterations", 8),
                        max_total_tokens=settings.harness.max_total_tokens,
                        max_tool_errors=scenario.get("max_tool_errors", 3),
                    ),
                )
                result = await loop.run(scenario["request"], scenario_id=scenario["id"])

            called, error_types = _read_log(result.log_path)
            checks = _evaluate(scenario, result, called, error_types)
            passed = all(ok for _, ok, _ in checks)

            results.append(
                {
                    "id": scenario["id"],
                    "title": scenario["title"],
                    "category": scenario["category"],
                    "request": " ".join(scenario["request"].split()),
                    "expected": scenario.get("expected", {}),
                    "obtained": {
                        "stop_reason": result.stop_reason.value,
                        "tools_called": called,
                        "error_types": error_types,
                        "confirmations": [c["outcome"] for c in result.confirmations],
                        "iterations": result.iterations,
                        "tool_errors": result.tool_errors,
                        "final_answer": result.final_answer,
                    },
                    "usage": result.usage,
                    "checks": [
                        {"name": name, "passed": ok, "detail": detail}
                        for name, ok, detail in checks
                    ],
                    "passed": passed,
                    "log": result.log_path.name,
                }
            )
        finally:
            for key in touched:
                os.environ.pop(key, None)

    _render(console, results)
    return results


def _render(console: Console, results: list[dict[str, Any]]) -> None:
    table = Table(title=f"functional test set - {len(results)} scenarios", show_lines=False)
    table.add_column("id")
    table.add_column("scenario", max_width=38)
    table.add_column("kind")
    table.add_column("stop")
    table.add_column("tools", justify="right")
    table.add_column("err", justify="right")
    table.add_column("tok", justify="right")
    table.add_column("result")

    for item in results:
        obtained = item["obtained"]
        table.add_row(
            item["id"],
            item["title"],
            item["category"],
            obtained["stop_reason"],
            str(len(obtained["tools_called"])),
            str(obtained["tool_errors"]),
            str(item["usage"]["total_tokens"]),
            "[green]PASS[/green]" if item["passed"] else "[red]FAIL[/red]",
        )
    console.print(table)

    failed = [i for i in results if not i["passed"]]
    for item in failed:
        console.print(f"[red]{item['id']} failed:[/red]")
        for check in item["checks"]:
            if not check["passed"]:
                console.print(f"    - {check['name']}: got {check['detail']}")

    total_tokens = sum(i["usage"]["total_tokens"] for i in results)
    total_cost = sum(i["usage"]["estimated_cost_usd"] for i in results)
    console.print(
        f"{len(results) - len(failed)}/{len(results)} passed | {total_tokens} tokens | "
        f"${total_cost:.6f} estimated"
    )

#!/usr/bin/env python3
"""Generate ``docs/tools.md`` by introspecting the running MCP server.

The Project Work brief asks for the documentation of every tool: name, description,
input and output parameter schema, effects on the data and an example invocation.
Writing that by hand guarantees it will drift from the code within a week, so it is
generated instead: the schemas come from ``tools/list`` and the examples are real calls
executed against a freshly seeded database.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp import Client

from vulnagent.mcp_server.server import build_server
from vulnagent.sidb.seed import seed

OUT = ROOT / "docs" / "tools.md"

# One representative call per tool. Executed in this order against the seeded database.
EXAMPLES: list[tuple[str, dict[str, Any]]] = [
    ("cmdb_search_assets", {"exposure": "internet", "min_business_criticality": 5, "limit": 3}),
    ("cmdb_get_asset", {"asset_identifier": "srv-es-prod-01"}),
    ("vuln_sync_from_tenable", {"since_days": 7}),
    ("risk_prioritize", {"top_n": 2}),
    ("vuln_list_findings", {"priority": "P1", "limit": 3}),
    ("shield_lookup", {"cve_id": "CVE-2026-90001", "asset_identifier": "srv-es-prod-01"}),
    ("remediation_open_ticket", {"finding_id": None, "action_type": "patch"}),
    ("apply_virtual_patch", {"finding_id": None, "shield_id": None}),
    ("rollback_virtual_patch", {"finding_id": None}),
]

EFFECTS = {
    "cmdb_search_assets": ("none (read)", "no"),
    "cmdb_get_asset": ("none (read)", "no"),
    "vuln_sync_from_tenable": (
        "writes `vulnerability`, `finding`, `audit_log`; no production host is touched",
        "no",
    ),
    "vuln_list_findings": ("none (read)", "no"),
    "risk_prioritize": ("writes `risk_assessment`, `audit_log`", "no"),
    "shield_lookup": ("none (read)", "no"),
    "remediation_open_ticket": (
        "writes `remediation_action`, may set `finding.state = accepted`, `audit_log`",
        "**yes**",
    ),
    "apply_virtual_patch": (
        "**loads an eBPF shield on a running host**; writes `remediation_action`, "
        "`finding.state = mitigated`, a new `risk_assessment`, `audit_log`",
        "**yes**",
    ),
    "rollback_virtual_patch": (
        "**unloads an eBPF shield from a running host**; writes `remediation_action`, "
        "`finding.state = open`, a new `risk_assessment`, `audit_log`",
        "**yes**",
    ),
}


def schema_rows(schema: dict[str, Any]) -> list[str]:
    properties = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    rows = ["| parameter | type | required | default | description |",
            "|---|---|---|---|---|"]
    for name, spec in properties.items():
        kind = spec.get("type")
        if kind is None and "anyOf" in spec:
            kind = "/".join(
                str(option.get("type")) for option in spec["anyOf"] if option.get("type") != "null"
            ) or "any"
        if spec.get("type") == "array":
            kind = f"array<{(spec.get('items') or {}).get('type', 'any')}>"
        default = spec.get("default")
        default_text = "-" if default is None else f"`{default}`"
        description = (spec.get("description") or "").replace("|", "/")
        rows.append(
            f"| `{name}` | {kind} | {'yes' if name in required else 'no'} | "
            f"{default_text} | {description} |"
        )
    if len(rows) == 2:
        rows.append("| _(none)_ | | | | |")
    return rows


def output_rows(schema: dict[str, Any] | None) -> list[str]:
    if not schema:
        return ["_This tool returns unstructured text._"]
    properties = schema.get("properties") or {}
    rows = ["| field | type | description |", "|---|---|---|"]
    for name, spec in properties.items():
        kind = spec.get("type")
        if kind is None and "anyOf" in spec:
            kind = "/".join(
                str(option.get("type")) for option in spec["anyOf"] if option.get("type") != "null"
            ) or "any"
        if kind == "array":
            items = spec.get("items") or {}
            ref = items.get("$ref", "")
            kind = f"array<{ref.rsplit('/', 1)[-1] or items.get('type', 'any')}>"
        if "$ref" in spec:
            kind = spec["$ref"].rsplit("/", 1)[-1]
        rows.append(f"| `{name}` | {kind} | {(spec.get('description') or '').replace('|', '/')} |")
    return rows


async def resolve_dynamic_ids() -> dict[str, int]:
    from sqlalchemy import select

    from vulnagent.sidb.database import session_scope
    from vulnagent.sidb.models import Asset, Finding, ShieldCatalogEntry, Vulnerability

    with session_scope() as session:
        finding = session.scalars(
            select(Finding)
            .join(Asset)
            .join(Vulnerability)
            .where(
                Asset.hostname == "srv-es-prod-01",
                Vulnerability.cve_id == "CVE-2026-90001",
            )
        ).first()
        shield = session.scalars(
            select(ShieldCatalogEntry).where(ShieldCatalogEntry.cve_id == "CVE-2026-90001")
        ).first()
        return {"finding_id": finding.finding_id, "shield_id": shield.shield_id}


async def main() -> int:
    seed(reset=True)
    ids = await resolve_dynamic_ids()

    server = build_server()
    async with Client(server) as client:
        listing = await client.list_tools()
        tools = {tool.name: tool for tool in listing.tools}

        results: dict[str, dict[str, Any]] = {}
        for name, arguments in EXAMPLES:
            call_args = {
                k: (ids.get(k, v) if v is None else v) for k, v in arguments.items()
            }
            result = await client.call_tool(name, call_args)
            payload = result.structured_content
            if payload is None and result.content:
                payload = {"text": result.content[0].text}
            results[name] = {
                "arguments": call_args,
                "is_error": result.is_error,
                "response": payload,
            }

    lines: list[str] = [
        "# MCP tool reference",
        "",
        "Generated by `scripts/generate_tool_docs.py` from the live server: the schemas",
        "below are the ones published by `tools/list`, and every example is a real call",
        "executed against a freshly seeded database. Do not edit this file by hand.",
        "",
        f"Server `{server.name}` version `{server.version}`, "
        f"{len(tools)} tools, {sum(1 for n in tools if EFFECTS.get(n, ('', 'no'))[1] != 'no')} "
        "of which require the operator's confirmation.",
        "",
        "## Summary",
        "",
        "| tool | effect on data | confirmation |",
        "|---|---|---|",
    ]
    for name in tools:
        effect, confirm = EFFECTS.get(name, ("-", "-"))
        lines.append(f"| [`{name}`](#{name.replace('_', '-')}) | {effect} | {confirm} |")

    for name, tool in tools.items():
        effect, confirm = EFFECTS.get(name, ("-", "-"))
        annotations = tool.annotations
        lines += [
            "",
            "---",
            "",
            f"## {name}",
            "",
            f"**{tool.title or name}**",
            "",
            (tool.description or "").strip(),
            "",
            "| property | value |",
            "|---|---|",
            f"| read-only | {'yes' if annotations and annotations.read_only_hint else 'no'} |",
            f"| destructive | {'yes' if annotations and annotations.destructive_hint else 'no'} |",
            f"| idempotent | {'yes' if annotations and annotations.idempotent_hint else 'no'} |",
            f"| reaches outside the system | "
            f"{'yes' if annotations and annotations.open_world_hint else 'no'} |",
            f"| effect on data | {effect} |",
            f"| operator confirmation | {confirm} |",
            "",
            "### Input",
            "",
            *schema_rows(tool.input_schema or {}),
            "",
            "### Output",
            "",
            *output_rows(tool.output_schema),
        ]

        example = results.get(name)
        if example:
            response = json.dumps(example["response"], indent=2, ensure_ascii=False, default=str)
            if len(response) > 2200:
                response = response[:2200] + "\n  ... (truncated)"
            lines += [
                "",
                "### Example",
                "",
                "```json",
                json.dumps(
                    {"name": name, "arguments": example["arguments"]},
                    indent=2,
                    ensure_ascii=False,
                    default=str,
                ),
                "```",
                "",
                f"Response{' (error)' if example['is_error'] else ''}:",
                "",
                "```json",
                response,
                "```",
            ]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"written {OUT} ({len(tools)} tools, {OUT.stat().st_size} bytes)")

    seed(reset=True)  # leave the database in its pristine demo state
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

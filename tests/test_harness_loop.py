"""Tests for the agent loop: stop conditions, error handling and the confirmation gate.

Every test drives the real MCP server over the in-memory transport with the scripted
provider, so what is exercised is the production code path minus the model's sampling.
"""

from __future__ import annotations

import pytest
from mcp import Client

from vulnagent.harness.confirmation import ScriptedPolicy
from vulnagent.harness.loop import AgentLoop, LoopConfig, StopReason
from vulnagent.harness.providers.base import ToolCall
from vulnagent.harness.providers.scripted import ScriptedProvider
from vulnagent.harness.registry import ToolRegistry, ValidationProblem
from vulnagent.mcp_server.server import build_server
from vulnagent.sidb.seed import seed


@pytest.fixture(scope="module", autouse=True)
def database():
    seed(reset=True)


async def drive(script, *, confirmations=None, config=None, request="test request", log_dir=None):
    from vulnagent.config import get_settings

    async with Client(build_server()) as client:
        loop = AgentLoop(
            client=client,
            provider=ScriptedProvider("scripted-v1", script=script),
            confirmation=ScriptedPolicy(confirmations or []),
            log_dir=log_dir or get_settings().log_dir / "tests",
            config=config or LoopConfig(max_iterations=6),
            persist_runs=False,
        )
        return await loop.run(request)


# -- stop conditions --------------------------------------------------------------


async def test_final_answer_stops_the_loop():
    result = await drive([{"text": "done"}])
    assert result.stop_reason is StopReason.FINAL_ANSWER
    assert result.final_answer == "done"
    assert result.iterations == 1


async def test_max_iterations_is_enforced():
    script = [{"tool": "cmdb_search_assets", "arguments": {"limit": i + 1}} for i in range(10)]
    result = await drive(script, config=LoopConfig(max_iterations=3))
    assert result.stop_reason is StopReason.MAX_ITERATIONS
    assert result.iterations == 3


async def test_repeating_one_call_trips_the_loop_detector():
    script = [{"tool": "cmdb_search_assets", "arguments": {"limit": 5}} for _ in range(5)]
    result = await drive(script, config=LoopConfig(max_iterations=8, max_repeated_calls=2))
    assert result.stop_reason is StopReason.LOOP_DETECTED
    assert result.iterations == 3


async def test_varying_the_arguments_is_progress_not_a_loop():
    script = [
        {"tool": "cmdb_search_assets", "arguments": {"limit": n}} for n in (1, 2, 3)
    ] + [{"text": "done"}]
    result = await drive(script, config=LoopConfig(max_iterations=8, max_repeated_calls=2))
    assert result.stop_reason is StopReason.FINAL_ANSWER


async def test_token_budget_stops_the_run():
    script = [{"tool": "cmdb_search_assets", "arguments": {"limit": i + 1}} for i in range(10)]
    result = await drive(script, config=LoopConfig(max_iterations=10, max_total_tokens=100))
    assert result.stop_reason is StopReason.TOKEN_BUDGET


async def test_too_many_tool_errors_stops_the_run():
    script = [
        {"tool": "cmdb_get_asset", "arguments": {"asset_identifier": f"ghost-{i}"}}
        for i in range(5)
    ]
    result = await drive(script, config=LoopConfig(max_iterations=8, max_tool_errors=2))
    assert result.stop_reason is StopReason.TOOL_ERROR_BUDGET
    assert result.tool_errors >= 2


# -- confirmation gate ------------------------------------------------------------


async def test_a_destructive_tool_without_approval_does_not_execute():
    script = [
        {"tool": "remediation_open_ticket", "arguments": {"finding_id": 1}},
        {"text": "the operator declined"},
    ]
    result = await drive(script, confirmations=[False])
    assert result.confirmations[0]["outcome"] == "denied"
    assert result.stop_reason is StopReason.FINAL_ANSWER
    # the denial reaches the model as a tool message, and is not counted as an error
    assert result.tool_errors == 0


async def test_aborting_at_the_prompt_ends_the_run():
    script = [{"tool": "remediation_open_ticket", "arguments": {"finding_id": 1}}]
    result = await drive(script, confirmations=["abort"])
    assert result.stop_reason is StopReason.USER_ABORT


async def test_read_only_tools_are_never_gated():
    script = [
        {"tool": "cmdb_search_assets", "arguments": {"limit": 2}},
        {"text": "listed"},
    ]
    result = await drive(script, confirmations=[])
    assert result.confirmations == []
    assert result.stop_reason is StopReason.FINAL_ANSWER


# -- validation and error classification -------------------------------------------


async def test_unknown_tool_is_reported_with_the_available_ones():
    async with Client(build_server()) as client:
        registry = ToolRegistry(client)
        await registry.discover()
        with pytest.raises(ValidationProblem) as excinfo:
            registry.validate(ToolCall(id="1", name="patch_everything", arguments={}))
    assert "unknown_tool" in excinfo.value.message
    assert "cmdb_search_assets" in excinfo.value.message


async def test_invalid_arguments_are_caught_before_the_call():
    async with Client(build_server()) as client:
        registry = ToolRegistry(client)
        await registry.discover()
        with pytest.raises(ValidationProblem) as excinfo:
            registry.validate(ToolCall(id="1", name="cmdb_get_asset", arguments={}))
    assert "invalid_arguments" in excinfo.value.message
    assert "asset_identifier" in excinfo.value.message


async def test_annotations_drive_the_gate():
    async with Client(build_server()) as client:
        registry = ToolRegistry(client)
        await registry.discover()
    assert registry.requires_confirmation("apply_virtual_patch")
    assert registry.requires_confirmation("remediation_open_ticket")
    assert not registry.requires_confirmation("cmdb_search_assets")
    assert not registry.requires_confirmation("risk_prioritize")


async def test_an_ambiguous_asset_is_refused_and_lists_the_candidates():
    script = [
        {"tool": "cmdb_get_asset", "arguments": {"asset_identifier": "srv-web"}},
        {"text": "which one?", "when": "last_error"},
    ]
    result = await drive(script)
    tool_messages = [m for m in result.messages if m["role"] == "tool"]
    assert any("ambiguous_asset" in m["content"] for m in tool_messages)
    assert any("srv-web-prod-01" in m["content"] for m in tool_messages)


# -- accounting --------------------------------------------------------------------


async def test_tokens_are_accounted_for_every_call():
    script = [
        {"tool": "cmdb_search_assets", "arguments": {"limit": 2}},
        {"text": "done"},
    ]
    result = await drive(script)
    assert result.usage["model_calls"] == 2
    assert result.usage["total_tokens"] > 0
    assert len(result.usage["tokens_per_call"]) == 2

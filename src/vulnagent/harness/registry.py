"""Tool registry: discovery over MCP, client-side validation, invocation.

Three responsibilities sit here so the loop stays readable.

**Discovery.** ``tools/list`` returns the catalogue with its JSON Schemas and
annotations. The registry converts them into :class:`ToolSpec` objects and remembers
which tools are destructive, which is what the confirmation gate reads.

**Validation before the call.** Arguments are checked against the schema on the client
side. The server would reject a bad call anyway, but validating here means the round
trip is skipped and - more importantly - the model receives a message written for it,
naming the offending field and the allowed values, instead of a Pydantic dump. On a
small local model this is the difference between recovering in one turn and looping.

**Invocation.** Calls the tool and flattens the MCP result into the single string the
model will read.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator
from mcp import Client

from vulnagent.harness.providers.base import ToolCall, ToolSpec


@dataclass
class ToolOutcome:
    content: str
    is_error: bool
    error_type: str | None = None
    structured: dict[str, Any] | None = None


class ValidationProblem(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ToolRegistry:
    def __init__(self, client: Client) -> None:
        self.client = client
        self.specs: dict[str, ToolSpec] = {}
        self._validators: dict[str, Draft202012Validator] = {}

    async def discover(self) -> list[ToolSpec]:
        listing = await self.client.list_tools()
        self.specs.clear()
        self._validators.clear()
        for tool in listing.tools:
            annotations = tool.annotations
            spec = ToolSpec(
                name=tool.name,
                description=(tool.description or "").strip(),
                input_schema=tool.input_schema or {"type": "object", "properties": {}},
                destructive=bool(annotations and annotations.destructive_hint),
                read_only=bool(annotations and annotations.read_only_hint),
            )
            self.specs[tool.name] = spec
            self._validators[tool.name] = Draft202012Validator(spec.input_schema)
        return list(self.specs.values())

    @property
    def tool_names(self) -> list[str]:
        return sorted(self.specs)

    def requires_confirmation(self, name: str) -> bool:
        spec = self.specs.get(name)
        return bool(spec and spec.destructive)

    # -- validation ---------------------------------------------------------------

    def validate(self, call: ToolCall) -> None:
        """Raise :class:`ValidationProblem` with a message written for the model."""
        if call.name not in self.specs:
            close = [n for n in self.tool_names if call.name.lower() in n or n in call.name.lower()]
            suggestion = f" Did you mean: {', '.join(close)}?" if close else ""
            raise ValidationProblem(
                f"[reason=unknown_tool] there is no tool called '{call.name}'.{suggestion} "
                f"Available tools: {', '.join(self.tool_names)}."
            )

        if "__malformed_json" in call.arguments:
            raise ValidationProblem(
                f"[reason=malformed_arguments] the arguments for '{call.name}' were not valid "
                "JSON. Emit a single JSON object matching the tool schema."
            )

        errors = sorted(
            self._validators[call.name].iter_errors(call.arguments), key=lambda e: list(e.path)
        )
        if not errors:
            return

        lines = []
        for error in errors[:5]:
            field = ".".join(str(p) for p in error.path) or "(root)"
            lines.append(f"{field}: {error.message}")
        schema = self.specs[call.name].input_schema
        required = schema.get("required", [])
        properties = ", ".join(sorted((schema.get("properties") or {}).keys()))
        raise ValidationProblem(
            f"[reason=invalid_arguments] the arguments for '{call.name}' do not match its "
            f"schema. Problems: {'; '.join(lines)}. Required fields: "
            f"{', '.join(required) if required else 'none'}. Accepted fields: {properties}."
        )

    # -- invocation ---------------------------------------------------------------

    async def call(self, call: ToolCall) -> ToolOutcome:
        result = await self.client.call_tool(call.name, call.arguments)

        texts: list[str] = []
        for block in result.content or []:
            text = getattr(block, "text", None)
            if text:
                texts.append(text)

        structured = getattr(result, "structured_content", None)
        if structured is not None and not result.is_error:
            content = json.dumps(structured, ensure_ascii=False, default=str)
        else:
            content = "\n".join(texts) or json.dumps(structured or {}, default=str)

        error_type = None
        if result.is_error:
            marker = content.split("[reason=", 1)
            error_type = marker[1].split("]", 1)[0] if len(marker) > 1 else "tool_error"

        return ToolOutcome(
            content=content,
            is_error=bool(result.is_error),
            error_type=error_type,
            structured=structured if isinstance(structured, dict) else None,
        )

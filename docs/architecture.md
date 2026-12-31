# Design decisions

Eight choices shaped this codebase. Each is recorded with the alternative that was
rejected, because in a Project Work the reasoning is the deliverable as much as the code.

---

### 1. The language model orchestrates; it does not score

`risk_prioritize` runs ordinary Python. The model may read a score and explain it, never
produce one.

*Alternative rejected:* let the model weigh VPR, EPSS, exposure and business criticality
in its reasoning. It produces a plausible ranking and a different one on the next run,
cannot be audited, and can be argued into raising a priority by a persuasive prompt. A
remediation SLA is a commitment to a customer; it has to come from code that a second
person can re-run and get the same answer from.

### 2. Two implementations behind every external port

`VulnFeedProvider` and `RemediationProvider` each have a real adapter and an offline one.
The fixture adapter parses records with the same function the live adapter uses, so the
normalisation collapses into a single code path.

*Alternative rejected:* mocking at test time only. That leaves the demo hostage to a
60-day Tenable trial and to a pre-release Shirudo, and it means the offline tests
exercise a different parser from the one that runs in production.

### 3. The gate derives from the protocol, not from a list

The harness reads `destructive_hint` from `tools/list`. A new write tool on the server is
gated automatically.

*Alternative rejected:* a `DESTRUCTIVE_TOOLS` constant in the harness. It is one forgotten
entry away from an agent loading an eBPF program on a production host unattended.

### 4. Anticipated failures are a message written for the model

Every tool error carries `[reason=...]`, one sentence of cause, and a hint naming the next
action. They derive from the SDK's `ToolError`, which is what makes the text reach the
model at all; anything else is reported as a bare `Error executing tool <name>`.

*Alternative rejected:* letting exceptions propagate. The model then sees a Pydantic dump,
cannot tell a transient failure from a permanent one, and retries the same call.

### 5. Arguments are validated on the client, before the call

`ToolRegistry.validate` checks the JSON Schema in the harness.

*Alternative rejected:* relying on server-side validation alone. It is correct but slower
by a round trip, and the server's message is written for a developer. On a 7B local model
the difference between "field required" and "required fields: asset_identifier; accepted
fields: ..." is the difference between recovery in one turn and a loop.

### 6. Seven explicit stop conditions, including a token budget

`final_answer`, `max_iterations`, `token_budget`, `tool_error_budget`, `loop_detected`,
`user_abort`, `fatal_error`.

*Alternative rejected:* an iteration ceiling alone. A model that cannot satisfy a request
does not stop; it repeats the same call until the context window fills. On a metered API
that failure mode has a price, and the loop detector compares the full call signature -
name plus arguments - so changing an argument still counts as progress.

### 7. A scripted provider as a first-class component

Scenarios run against a deterministic stand-in by default.

*Alternative rejected:* testing only against a real model. That mixes two failure sources.
With the scripted provider a red test means the harness is broken; the same suite runs
against Ollama to measure the model instead.

### 8. The agent's observability survives a reseed

`seed --reset` empties the business tables and leaves `agent_run`, `agent_step` and
`audit_log` intact.

*Alternative rejected:* dropping everything. Scenarios that reseed would destroy the cost
and reliability history the test campaign is measuring - which is exactly what the first
version did, and why the split exists.

---

## Known limitations

- **No schema migrations.** A change to the data model needs
  `vulnagent seed --recreate-schema`. Alembic is the obvious next step.
- **The confirmation gate lives in the client.** A different MCP client could call
  `apply_virtual_patch` without asking anyone. The server records every write in
  `audit_log`, but recording is not preventing: a production deployment should require a
  signed approval token at the server boundary.
- **Attestation needs a verifier off the target.** Without `SHIRUDO_VERIFIER_BINARY` the
  adapter collects the TPM evidence and reports it as unverified, which is honest but not
  useful; a target that verifies its own quote proves nothing.
- **The risk engine has no feedback loop.** Weights were calibrated once against the
  reference inventory. A production system would compare the ranking against which
  findings were actually exploited or escalated.

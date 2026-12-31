# vulnagent-mcp

![CI](https://github.com/<your-account>/vulnagent-mcp/actions/workflows/ci.yml/badge.svg)

An MCP server and a hand-written agentic harness for **risk-based vulnerability
management**, built as a Project Work for the degree course *Informatica per le Aziende
Digitali* (L-31), track 26: *Integrazione di AI agent nel sistema informativo di
un'impresa*.

The company is **Sintesi Digitale S.r.l.**, a fictitious 45-person Italian ICT and
cybersecurity consultancy. The process is the vulnerability lifecycle: detection,
risk-based triage, remediation decision, execution, evidence. The agent turns a request
in plain language into tool calls against the company information system.

```
"Quali server esposti su internet hanno un finding P1,
 e cosa posso fare subito per il più grave?"
                    |
                    v
   +--------------------------------------+
   |  Agentic harness (loop written here) |
   |  stop conditions - HITL - JSONL log  |
   +--------------------------------------+
                    | MCP 2026-07-28
                    v
   +--------------------------------------+
   |  MCP server - 9 tools, 4 of them write |
   |  deterministic risk engine            |
   +--------------------------------------+
      |             |                |
   CMDB +      Tenable VM        Shirudo
   vuln register  (scanner)    (eBPF shields)
```

---

## What it does

**Phase 1 - prioritise.** Findings are imported from Tenable Vulnerability Management
and scored by a deterministic engine:

```
SCORE = minaccia + esposizione + business          (3 - 30)

minaccia    1-10   VPR v2 and EPSS band tables, 60/40, floored at 9.0 for CISA KEV
esposizione 1-10   internet 10 | DMZ 6 | private 3
business    1-10   derived from the RPO, RTO and MTD of the business service,
                   adjusted for the role of the asset inside it
```

The sum is then multiplied by a **threat gate** (`0.40 + 0.60 x minaccia/10`), which
stops a trivial finding on a vital host reaching the top band, and by `0.40` when a
shield is already active. Bands: P1 >= 22 (SLA 3 days), P2 >= 16 (7), P3 >= 10 (30),
P4 (90). The language model orchestrates; it never computes a score.

**Phase 2 - act.** For each finding the agent proposes the vendor patch, a temporary
[Shirudo](https://openai.com/index/introducing-shirudo/) eBPF shield that blocks the
exploitable code path on a running host without a reboot, or a formal risk acceptance.
Anything that touches a production host stops and asks a human first.

> Shirudo applies a **mitigation, not a fix**. After a shield is loaded the finding is
> `mitigated`, the vulnerable code is still installed, and the vendor patch still has to
> be scheduled. The code enforces this: `apply_virtual_patch` can never set a finding to
> `fixed`.

---

## Architecture

```mermaid
flowchart TB
    subgraph OP["Operator workstation"]
        CLI["Agentic harness<br/>Typer CLI"]
        OLL["Ollama<br/>local model"]
    end

    subgraph SRV["MCP server"]
        TOOLS["9 MCP tools<br/>JSON Schema + annotations"]
        RISK["Risk engine<br/>deterministic"]
    end

    subgraph DATA["Information system"]
        DB[("CMDB + vulnerability<br/>register + audit")]
    end

    subgraph EXT["External systems"]
        TEN["Tenable VM<br/>cloud.tenable.com"]
        SHI["Shirudo host<br/>eBPF shields"]
    end

    CLI -->|"MCP: stdio or streamable-http"| TOOLS
    CLI <-->|"chat + tools"| OLL
    TOOLS --> RISK
    TOOLS --> DB
    TOOLS -->|"VulnFeedProvider"| TEN
    TOOLS -->|"RemediationProvider"| SHI

    style OP fill:#f4f7fb,stroke:#2c5f8d
    style SRV fill:#f4f7fb,stroke:#2c5f8d
    style DATA fill:#fcfcfd,stroke:#8a9ba8
    style EXT fill:#fcfcfd,stroke:#8a9ba8
```

Both external systems sit behind an abstract port with two implementations:

| port | real adapter | offline adapter |
|---|---|---|
| `VulnFeedProvider` | `TenableVMProvider` - async export API | `FixtureProvider` - recorded export |
| `RemediationProvider` | `ShirudoAdapter` - `shirudo` CLI over SSH | `SimulatedRemediationProvider` |

The fixture adapter parses its records with the *same* function the live adapter uses,
so the normalisation exercised offline is the normalisation that runs against the API.

The UML diagrams the report requires are under [`docs/diagrams`](docs/diagrams):
[use case](docs/diagrams/01-use-case.png) ·
[ER schema](docs/diagrams/02-er.png) ·
[MCP server classes](docs/diagrams/03-class-mcp-server.png) ·
[harness classes](docs/diagrams/04-class-harness.png) ·
[agent cycle sequence](docs/diagrams/05-sequence-agent-cycle.png) ·
[deployment](docs/diagrams/06-deployment.png).

---

## The tools

Full reference, generated from the live server, in [`docs/tools.md`](docs/tools.md).

| tool | effect | confirmation |
|---|---|---|
| `cmdb_search_assets` | read | no |
| `cmdb_get_asset` | read | no |
| `vuln_sync_from_tenable` | writes the vulnerability register | no |
| `vuln_list_findings` | read | no |
| `risk_prioritize` | writes risk assessments | no |
| `shield_lookup` | read | no |
| `remediation_open_ticket` | writes a remediation action | **yes** |
| `apply_virtual_patch` | **loads an eBPF shield on a running host** | **yes** |
| `rollback_virtual_patch` | **unloads an eBPF shield** | **yes** |

Which tools are gated is not a list maintained by hand: the harness reads the
`destructive_hint` annotation from `tools/list`. Adding a write tool to the server makes
it gated automatically.

---

## Install

Requires Python 3.11 or later. Check with `python3.11 --version`: on several distributions `python3` is still 3.9, and that is the single most common reason the install fails.

```bash
git clone https://github.com/<your-account>/vulnagent-mcp.git
cd vulnagent-mcp

# Use the 3.11+ interpreter by name. On Amazon Linux 2023, RHEL 9 and Debian 11,
# plain `python3` is 3.9 and the install fails with
# "requires a different Python: 3.9.x not in '>=3.11'".
python3.11 -m venv .venv && source .venv/bin/activate
python --version                   # must say 3.11 or later before you go on

pip install --upgrade pip
pip install -e ".[dev]"            # add ",shirudo" for the real Shirudo adapter
                                   # add ",postgres" to use PostgreSQL

cp .env.example .env               # defaults run fully offline

python scripts/generate_fixtures.py
vulnagent seed --reset
```

Starting from a bare AWS account instead? [`docs/install-ec2.md`](docs/install-ec2.md)
walks the whole thing, from which AMI to pick to the first agent command.

### On AWS CloudShell

CloudShell is the quickest way to try this on AWS: free, no instance to launch, and
everything except the real Shirudo host works. Two things about it break the steps
above, so there is a bootstrap script:

```bash
cd ~ && tar xzf vulnagent-mcp.tar.gz && cd mcp-vuln-agent
./scripts/cloudshell-setup.sh
source .venv/bin/activate
```

Only `/home/cloudshell-user` survives a session restart, so keep the project there and
expect to re-run the script at the start of each session: anything `dnf` installed is
gone, including the Python 3.11 the virtual environment points at. The script is
idempotent and takes milliseconds when there is nothing to do.

The persistent home is 1 GB, which fits the project and its virtual environment with
room to spare. What CloudShell cannot do: systemd, Docker, and therefore the PostgreSQL
container and the systemd unit - use SQLite, which is the default, and run the server in
the foreground or over `stdio`.

Running a local model (recommended by the brief, and free):

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:7b             # any tool-calling model works
export LLM_PROVIDER=ollama LLM_MODEL=qwen2.5:7b
```

Or any OpenAI-compatible service:

```bash
export LLM_PROVIDER=groq LLM_MODEL=openai/gpt-oss-120b LLM_API_KEY=...
vulnagent models          # check the identifier is still served before you rely on it
```

Model identifiers are the one piece of configuration that rots on its own: vendors
retire them without notice and the resulting 404 reads like a rejected key. Whatever
this README says today, run `vulnagent models` and take the name from there.

---

## Run

```bash
vulnagent tools                                  # what the server publishes
vulnagent ask "Quali server esposti su internet hanno un finding P1?"
vulnagent ask "Applica il virtual patch per CVE-2026-90001 su srv-es-prod-01" --trace
vulnagent scenarios                              # the 15 functional scenarios
vulnagent report                                 # tokens and cost per run
vulnagent logs <run-id>                          # replay a structured log
```

The MCP server can also be started on its own:

```bash
python -m vulnagent.mcp_server.server --transport stdio
python -m vulnagent.mcp_server.server --transport streamable-http --host 0.0.0.0 --port 8765
vulnagent ask "..." --mcp http://10.20.0.10:8765/mcp
```

---

## Testing

```bash
ruff check src tests scripts   # lint
pytest -q                      # 64 unit tests: risk engine, loop, validation, gate
vulnagent scenarios            # 15 end-to-end functional scenarios
```

None of this needs an API key or a network: the fixture and simulated adapters cover
the whole chain, and the scenarios run against the deterministic provider. The same
sequence runs in GitHub Actions on every push, on Python 3.11 and 3.13
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), together with two checks that
are easy to break by accident: that the server still publishes nine tools with exactly
three of them gated behind a confirmation, and that `docs/tools.md` has been
regenerated after a change to a tool.

The scenario set covers nine nominal cases and six anomalies: an ambiguous request, a
request outside the process, a tool that fails, a tool called with invalid parameters, a
tool that does not exist, and a confirmation the operator denies. Results land in
[`docs/test-results.json`](docs/test-results.json).

Scenarios run by default against a deterministic **scripted provider**, so a failure
means the harness is broken rather than that the model had a bad day. Re-run the same
set against a real model with `vulnagent scenarios --provider ollama`.

### Reproducing the token figures

The token count of a run is not a property of this code alone: it depends on how large
the JSON Schemas published by `tools/list` are, and those are generated by the MCP SDK
and by Pydantic. Upgrading from mcp 2.3.0 to 2.4.1 made them more compact and lowered
the whole campaign by about 9%, from 107.7k to 97.5k tokens, without a line of this
project changing. Install from `requirements.lock.txt` to reproduce the figures quoted
in the report:

```bash
pip install -r requirements.lock.txt && pip install -e . --no-deps
vulnagent scenarios --price-per-mtok "0.15,0.60"
# 15/15 passed | 97577 tokens | $0.015079 estimated
```

---

## Connecting to real systems

Everything above runs offline. To use the real back-ends:

```bash
# Tenable Vulnerability Management
export VULNAGENT_VULN_FEED=tenable
export TENABLE_ACCESS_KEY=... TENABLE_SECRET_KEY=...

# Shirudo on a target host
export VULNAGENT_REMEDIATION=shirudo
export SHIRUDO_SSH_HOST=10.20.0.20 SHIRUDO_SSH_USER=ubuntu \
       SHIRUDO_SSH_KEY_PATH=~/.ssh/shirudo-demo.pem
```

Until then everything runs on the synthetic dataset, documented asset by asset and CVE
by CVE in [`docs/dataset.md`](docs/dataset.md), including the expected scores and the
environment variables that inject failures.

The EC2 + Ubuntu demo environment is described step by step in
[`docs/runbook-demo.md`](docs/runbook-demo.md); installation from scratch in
[`docs/install-ec2.md`](docs/install-ec2.md).

---

## Repository layout

```
src/vulnagent/
├── config.py                  environment-driven settings
├── ingest.py                  normalised findings -> information system
├── scoring.py                 risk engine -> stored assessments
├── risk/engine.py             the deterministic scoring model
├── sidb/                      the information system: models, repository, seed, dataset
├── integrations/
│   ├── vuln_feed/             VulnFeedProvider: tenable | fixture
│   └── remediation/           RemediationProvider: shirudo | simulated
├── mcp_server/                MCP server, tools, schemas, structured errors
└── harness/
    ├── loop.py                the agent loop
    ├── registry.py            discovery, client-side validation, invocation
    ├── confirmation.py        human-in-the-loop gate
    ├── observability.py       JSONL logging and token accounting
    ├── scenarios.py           functional test runner
    ├── cli.py                 command-line interface
    └── providers/             ollama | openai-compatible | anthropic | scripted
```

---

## Notes on the data and the dependencies

All data is **synthetic**. The CMDB holds team names and functional mailboxes, never
natural persons. **Every CVE identifier is fictitious**: they use the `CVE-2026-9xxxx`
range and correspond to no real advisory. Product names and score distributions are
realistic so that the behaviour of the risk engine is meaningful.

The brief forbids agentic frameworks that supply the execution loop. This project uses
none: no LangChain, LangGraph, CrewAI or AutoGen, and no vendor API that runs the loop
server-side. The dependencies are the official MCP SDK for the transport, the vendors'
HTTP APIs for the models, and SQLAlchemy, Pydantic, Typer, Rich and jsonschema as
ordinary libraries. The loop, the stop conditions, the retry policy, the validation, the
confirmation gate and the logging are all in `src/vulnagent/harness/`.

## Licence

MIT. See [LICENSE](LICENSE).

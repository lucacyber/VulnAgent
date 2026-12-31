# Caricare il progetto su GitHub a mano

Istruzioni per chi non può usare `git push` e carica dall'interfaccia web di GitHub.

## La trappola

L'interfaccia web di GitHub accetta il trascinamento di una cartella, ma **il selettore
di file del sistema operativo salta le cartelle e i file nascosti**, quelli che iniziano
con un punto. Nel progetto ce ne sono tre, e uno è importante:

| File nascosto | Cosa succede se lo perdi |
|---|---|
| `.github/workflows/ci.yml` | nessuna pipeline: niente test automatici, niente badge verde |
| `.gitignore` | finiscono nel repository la base dati, i log e le cartelle di cache |
| `.env.example` | chi clona non sa quali variabili d'ambiente esistono |

Questo file li riporta per intero più sotto: dopo il caricamento li ricrei a mano in un
minuto.

## Procedura

1. Su GitHub: **New repository**, nome `vulnagent-mcp`, senza README, senza .gitignore,
   senza licenza. Deve nascere vuoto.
2. Nel repository vuoto: **uploading an existing file**.
3. Trascina il **contenuto** della cartella `mcp-vuln-agent`, non la cartella stessa:
   `src`, `tests`, `docs`, `scripts`, `data`, `deploy`, più `README.md`, `LICENSE`,
   `Makefile`, `pyproject.toml`, `requirements.lock.txt`, `docker-compose.yml`,
   `CHANGELOG.md`.
4. Scrivi come messaggio di commit `Project Work PW26: server MCP e harness agentico` e
   conferma.
5. Ricrea i tre file nascosti: **Add file -> Create new file**, incolla come nome il
   percorso completo (scrivendo `.github/workflows/ci.yml` GitHub crea da solo le
   cartelle), incolla il contenuto da qui sotto, salva.
6. Apri `README.md` dal browser e sostituisci `<your-account>` con il tuo nome utente,
   nel badge in cima e nei comandi `git clone`.

Finito il passo 5, la pipeline parte da sola: installa su Python 3.11 e 3.13, esegue
lint, i 64 test unitari, i 15 scenari e i due controlli di contratto sul server MCP.

## Verifica dopo il caricamento

Nel repository devono esserci **91 file**. Controlli rapidi dal browser:

- `src/vulnagent/` contiene 7 sottocartelle e il modulo `config.py`
- `docs/diagrams/` contiene 6 file `.puml`, 6 `.svg` e 6 `.png`
- la scheda **Actions** mostra un'esecuzione in corso o completata

---


## `.github/workflows/ci.yml`

```yaml
name: CI

# Runs the whole project on a clean machine at every push. It is the answer to the
# question "does this actually work if someone else clones it?", and it needs no API
# key: the fixture and simulated adapters cover the full chain, and the functional
# scenarios run against the deterministic provider.

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        # The floor declared in pyproject.toml and the current release. If the floor
        # breaks, the declaration is wrong and should be raised.
        python-version: ["3.11", "3.13"]

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
          cache: pip

      - name: Install
        run: pip install -e ".[dev]"

      - name: Lint
        run: ruff check src tests scripts

      - name: Build the synthetic dataset
        run: |
          python scripts/generate_fixtures.py
          vulnagent seed --recreate-schema

      - name: Unit tests
        run: pytest -q

      - name: The MCP server publishes its nine tools
        run: |
          vulnagent tools --mcp inproc --json > /tmp/tools.json
          python - <<'EOF'
          import json, sys
          tools = json.load(open("/tmp/tools.json"))
          names = sorted(t["name"] for t in tools)
          gated = sorted(
              t["name"] for t in tools
              if (t.get("annotations") or {}).get("destructive_hint")
          )
          print(f"{len(tools)} tools: {', '.join(names)}")
          print(f"{len(gated)} require confirmation: {', '.join(gated)}")
          assert len(tools) == 9, f"expected 9 tools, found {len(tools)}"
          assert gated == [
              "apply_virtual_patch",
              "remediation_open_ticket",
              "rollback_virtual_patch",
          ], f"the confirmation gate covers the wrong set: {gated}"
          EOF

      - name: Functional scenarios
        run: vulnagent scenarios --price-per-mtok "0.15,0.60" --out scenario-results.json

      - name: Every scenario passed
        run: |
          python - <<'EOF'
          import json, sys
          results = json.load(open("scenario-results.json"))
          failed = [r["id"] for r in results if not r["passed"]]
          total = sum(r["usage"]["total_tokens"] for r in results)
          cost = sum(r["usage"]["estimated_cost_usd"] for r in results)
          print(f"{len(results) - len(failed)}/{len(results)} passed | "
                f"{total} tokens | ${cost:.6f}")
          if failed:
              sys.exit(f"failed: {', '.join(failed)}")
          EOF

      - name: The generated tool reference is up to date
        run: |
          python scripts/generate_tool_docs.py
          git diff --exit-code -- docs/tools.md \
            || { echo "::error::docs/tools.md is stale: run scripts/generate_tool_docs.py and commit it"; exit 1; }

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: run-logs-py${{ matrix.python-version }}
          path: |
            scenario-results.json
            logs/
          retention-days: 7

  reproducible-figures:
    # The token counts quoted in the report depend on the size of the JSON Schemas the
    # MCP SDK generates, so they only hold for the pinned versions. This job installs
    # from the lock file and checks the campaign still measures what the report says.
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
          cache: pip

      - name: Install the pinned versions
        run: |
          pip install -r requirements.lock.txt
          pip install -e . --no-deps

      - name: Measure the campaign
        run: |
          python scripts/generate_fixtures.py
          vulnagent seed --recreate-schema
          vulnagent scenarios --price-per-mtok "0.15,0.60" --out scenario-results.json

      - name: The figures match the ones quoted in the report
        run: |
          python - <<'EOF'
          import json
          EXPECTED, TOLERANCE = 97_512, 0.02
          results = json.load(open("scenario-results.json"))
          total = sum(r["usage"]["total_tokens"] for r in results)
          drift = abs(total - EXPECTED) / EXPECTED
          print(f"measured {total} tokens, report quotes {EXPECTED} ({drift:.1%} drift)")
          if drift > TOLERANCE:
              raise SystemExit(
                  "the measurement moved by more than 2%: update the figures in the "
                  "report, or find out which dependency changed the tool schemas"
              )
          EOF
```


## `.gitignore`

```bash
__pycache__/
*.py[cod]
.venv/
venv/
*.egg-info/
build/
dist/
.pytest_cache/
.ruff_cache/
.mypy_cache/
.env
data/*.db
logs/
.DS_Store
```


## `.env.example`

```bash
# Copy to .env. Every value below is the offline default: the project runs end to end
# with no external service and no API key.

# ---------- information system database ----------
# SQLite by default. For the EC2 demo:
#   VULNAGENT_DB_URL=postgresql+psycopg://vulnagent:change-me@127.0.0.1:5432/vulnagent
VULNAGENT_DB_URL=sqlite:///data/vulnagent.db
VULNAGENT_DB_ECHO=false
VULNAGENT_LOG_DIR=logs

# ---------- vulnerability feed ----------
# fixture = replay a recorded export (offline, reproducible)
# tenable = call cloud.tenable.com
VULNAGENT_VULN_FEED=fixture
VULNAGENT_FIXTURE_PATH=data/fixtures/tenable_export.json
TENABLE_BASE_URL=https://cloud.tenable.com
# TENABLE_ACCESS_KEY=
# TENABLE_SECRET_KEY=

# ---------- remediation back-end ----------
# simulated = in-memory state machine (offline, reproducible)
# shirudo   = drive the shirudo CLI on a target host over SSH
VULNAGENT_REMEDIATION=simulated
# SHIRUDO_SSH_HOST=10.20.0.20
# SHIRUDO_SSH_PORT=22
# SHIRUDO_SSH_USER=ubuntu
# SHIRUDO_SSH_KEY_PATH=~/.ssh/shirudo-demo.pem
# SHIRUDO_BINARY=shirudo
# SHIRUDO_SUDO=true
# SHIRUDO_REQUIRE_ATTESTATION=true

# ---------- MCP server ----------
MCP_TRANSPORT=stdio
MCP_HOST=127.0.0.1
MCP_PORT=8765
# MCP_BEARER_TOKEN=

# ---------- language model ----------
# ollama | openai | groq | openrouter | together | anthropic | scripted
LLM_PROVIDER=ollama
LLM_MODEL=qwen2.5:7b
# LLM_BASE_URL=http://127.0.0.1:11434
# LLM_API_KEY=
LLM_TEMPERATURE=0.0
LLM_TIMEOUT=120

# ---------- agent loop ----------
AGENT_MAX_ITERATIONS=8
AGENT_MAX_TOKENS=60000
AGENT_MAX_TOOL_ERRORS=3
# Never set this against production: it skips the human-in-the-loop gate.
AGENT_AUTO_APPROVE=false
```

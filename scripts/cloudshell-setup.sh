#!/usr/bin/env bash
#
# Bootstrap per AWS CloudShell.
#
# CloudShell ha due caratteristiche che rompono la procedura di installazione normale:
#
#   1. sopravvive al riavvio della sessione solo /home/cloudshell-user. Tutto ciò che
#      installi con dnf finisce fuori da lì e sparisce: è il motivo per cui i file messi
#      in /opt non si ritrovano, e per cui python3.11 va reinstallato ogni volta.
#   2. l'interprete predefinito è Python 3.9, sotto il minimo richiesto dal progetto.
#
# Lo script è idempotente: eseguilo all'inizio di ogni sessione, fa solo ciò che manca.
# In una sessione già pronta impiega meno di un secondo.
#
#   cd ~/mcp-vuln-agent && ./scripts/cloudshell-setup.sh
#
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

say() { printf '\n\033[1;34m==>\033[0m %s\n' "$1"; }

case "$PROJECT_DIR" in
  /home/*) ;;
  *) printf '\033[1;33mAttenzione:\033[0m il progetto è in %s.\n' "$PROJECT_DIR"
     printf 'Su CloudShell solo la cartella utente sopravvive al riavvio della sessione.\n'
     printf 'Spostalo con:  mv %s ~/\n\n' "$PROJECT_DIR" ;;
esac

# --- 1. interprete -------------------------------------------------------------------
if ! command -v python3.11 >/dev/null 2>&1; then
  say "installo Python 3.11 (CloudShell lo perde a ogni riavvio della sessione)"
  sudo dnf install -y -q python3.11 python3.11-pip
fi
echo "interprete: $(python3.11 --version)"

# --- 2. ambiente virtuale ------------------------------------------------------------
# Vive nella cartella utente, quindi persiste, ma punta all'interprete con un collegamento
# simbolico: se la sessione viene riciclata e python3.11 sparisce, il collegamento resta
# rotto. In quel caso l'ambiente va rifatto, non riparato.
if ! .venv/bin/python --version >/dev/null 2>&1; then
  say "(ri)creo l'ambiente virtuale"
  rm -rf .venv
  python3.11 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

# --- 3. progetto ---------------------------------------------------------------------
if ! python -c "import vulnagent" >/dev/null 2>&1; then
  say "installo il progetto e le dipendenze"
  python -m pip install --quiet --upgrade pip
  python -m pip install --quiet -e ".[dev]"
fi

# --- 4. dati -------------------------------------------------------------------------
[ -f .env ] || cp .env.example .env
[ -f data/fixtures/tenable_export.json ] || {
  say "genero gli export sintetici"
  python scripts/generate_fixtures.py
}
[ -f data/vulnagent.db ] || {
  say "popolo il sistema informativo"
  vulnagent seed --recreate-schema
}

# --- fatto ---------------------------------------------------------------------------
VERSION="$(python -c 'import importlib.metadata as m; print(m.version("vulnagent-mcp"))')"
cat <<EOF

 vulnagent-mcp $VERSION pronto in $PROJECT_DIR

 Questo script gira in una sotto-shell, quindi l'ambiente virtuale non resta attivo
 nel tuo terminale. Attivalo tu:

   source .venv/bin/activate

 Poi:
   vulnagent tools            i nove tool pubblicati dal server MCP
   vulnagent scenarios        i 15 scenari funzionali (nessuna chiave API)
   pytest -q                  i 64 test unitari
   vulnagent ask "..."        richiede un modello: export LLM_PROVIDER=...

EOF

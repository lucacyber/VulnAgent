"""Finto endpoint OpenAI-compatibile, per collaudare il percorso 'modello reale'.

Non simula un modello: risponde con una sequenza fissa di tool call seguite da un
testo. Serve a verificare che OpenAICompatibleProvider parli davvero il dialetto giusto
- serializzazione dei messaggi, tool_call_id, contatori di token - senza consumare una
chiave API. Se l'harness funziona contro questo, funziona contro Groq o OpenAI.

Il provider deterministico (`ScriptedProvider`) collauda il ciclo ma scavalca del tutto
lo strato HTTP: un errore nella serializzazione dei messaggi o nel formato delle tool
call non lo vedresti mai. Questo finto server copre esattamente quel pezzo.

    python scripts/mock_llm_server.py &
    export LLM_PROVIDER=openai LLM_BASE_URL=http://127.0.0.1:9999/v1 \
           LLM_API_KEY=test LLM_MODEL=mock-1
    vulnagent ask "Quali sono i finding urgenti?" --mcp inproc --auto-approve --trace

La sequenza programmata esercita il caso più interessante: prima invoca un tool con un
parametro non valido, poi legge l'errore strutturato e si corregge.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 9999


def plan(messages: list[dict]) -> dict:
    """Decide la mossa successiva guardando quanti risultati di tool sono già arrivati."""
    tool_results = [m for m in messages if m.get("role") == "tool"]
    errors = [m for m in tool_results if "[reason=" in str(m.get("content", ""))]

    # Dopo un errore, correggi: è il comportamento che vogliamo osservare.
    if errors and len(tool_results) == 1:
        return {
            "tool": "vuln_list_findings",
            "arguments": {"priority": "P1", "limit": 5},
        }
    if not tool_results:
        return {"tool": "vuln_list_findings", "arguments": {"priority": "URGENT"}}
    if len(tool_results) == 2:
        return {"tool": "cmdb_get_asset", "arguments": {"asset_identifier": "srv-es-prod-01"}}
    return {
        "text": "Ho interpretato 'urgente' come P1. I finding in testa sono su "
        "srv-vpn-prod-01 e srv-es-prod-01; il secondo ha uno shield disponibile."
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silenzio
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        step = plan(body.get("messages", []))

        if "tool" in step:
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": f"call_{step['tool'][:8]}",
                        "type": "function",
                        "function": {
                            "name": step["tool"],
                            "arguments": json.dumps(step["arguments"]),
                        },
                    }
                ],
            }
            finish = "tool_calls"
        else:
            message = {"role": "assistant", "content": step["text"]}
            finish = "stop"

        payload = {
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "model": body.get("model", "mock"),
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 40, "total_tokens": 1240},
        }
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()

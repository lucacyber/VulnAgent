"""Produce a paste-ready log extract from a structured run log.

    python scripts/evidence.py last
    python scripts/evidence.py 20261229T113812
    python scripts/evidence.py last --out docs/evidence/03-priorita.txt

The replay printed by ``vulnagent logs`` is meant for reading on a terminal and is
too wide for a page. This writes the same run as a narrow block suitable for an
appendix: the question, each tool call with its arguments, the outcome of the
confirmation gate where there is one, and the accounting at the end.

Full prompts and raw tool payloads are deliberately left out. They run to thousands
of tokens and would bury the thing the extract is meant to show.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

WIDTH = 78


def _wrap(text: str, indent: int = 0, width: int = WIDTH) -> list[str]:
    import textwrap

    pad = " " * indent
    # break_on_hyphens would split srv-es-prod-01 across two lines, which in an
    # appendix reads as two different hosts.
    return textwrap.wrap(text, width=width - indent, initial_indent=pad,
                         subsequent_indent=pad, break_on_hyphens=False) or [pad]


def render(path: pathlib.Path) -> str:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    out: list[str] = []
    step = 0
    tail_start: int | None = None   # where the closing text-only answer begins
    tail_text = ""

    for r in records:
        event = r.get("event")

        if event == "run_start":
            out.append("=" * WIDTH)
            out += _wrap(f"domanda: {r.get('user_request', '')}")
            provider, model = r.get("provider", "?"), r.get("model", "?")
            scen = r.get("scenario_id")
            line = f"provider: {provider} / {model}"
            if scen:
                line += f"   scenario: {scen}"
            out.append(line)
            out.append(f"run: {r.get('run_id', '?')}")
            out.append("=" * WIDTH)

        elif event == "llm_response":
            calls = r.get("tool_calls") or []
            if calls:
                continue  # the tool_call records that follow say it better
            text = (r.get("text") or "").strip()
            if text:
                step += 1
                tail_start, tail_text = len(out), text
                out.append("")
                out.append(f"[{step}] il modello risponde senza chiamare strumenti")
                out += _wrap(text[:600], indent=4)

        elif event == "tool_call":
            step += 1
            args = json.dumps(r.get("arguments"), ensure_ascii=False, default=str)
            out.append("")
            out.append(f"[{step}] chiamata   {r.get('tool')}")
            out += _wrap(f"argomenti: {args}", indent=4)

        elif event == "confirmation":
            outcome = r.get("outcome", "?")
            mark = "CONCESSA" if outcome in ("approved", "auto_approved") else "NEGATA"
            out.append(f"    GATE DI CONFERMA -> {mark}  ({outcome})")
            if r.get("reason"):
                out += _wrap(f"motivo: {r['reason']}", indent=4)

        elif event == "tool_result":
            # A denied confirmation carries an error_type but is_error is false: the
            # operator said no, the system did not fail. Spelling that out here saves
            # the reader of the appendix from reading "esito ok [user_denied]".
            if r.get("error_type") == "user_denied":
                verdict = "esito: rifiuto dell'operatore, non un errore"
            elif r.get("is_error"):
                verdict = "esito: errore"
            else:
                verdict = "esito ok"
            extra = (
                f"  [{r['error_type']}]"
                if r.get("error_type") and r.get("error_type") != "user_denied"
                else ("  [user_denied]" if r.get("error_type") == "user_denied" else "")
            )
            latency = r.get("latency_ms")
            lat = f"  {latency} ms" if latency is not None else ""
            out.append(f"    {verdict}{extra}{lat}")
            payload = r.get("result")
            if payload is not None:
                text = payload if isinstance(payload, str) else json.dumps(
                    payload, ensure_ascii=False, default=str
                )
                out += _wrap(text[:400], indent=4)

        elif event == "error":
            out.append(f"    ERRORE [{r.get('error_type')}]")
            out += _wrap(str(r.get("message", ""))[:300], indent=4)

        elif event == "run_end":
            out.append("")
            out.append("-" * WIDTH)
            answer = (r.get("final_answer") or "").strip()
            # The closing text-only response IS the final answer. Printing it twice
            # doubles the length of every extract for no added evidence.
            if answer and tail_start is not None and answer[:600] == tail_text[:600]:
                del out[tail_start:]
                out.append("")
                out.append("-" * WIDTH)
            if answer:
                out.append("risposta finale:")
                out += _wrap(answer[:900], indent=4)
                out.append("")
            out.append(
                f"arresto: {r.get('stop_reason')}   iterazioni: {r.get('iterations')}   "
                f"chiamate: {r.get('tool_calls')} ({r.get('tool_errors')} errori)"
            )
            cost = r.get("estimated_cost_usd") or 0.0
            out.append(
                f"token: {r.get('total_tokens')} "
                f"(in {r.get('prompt_tokens')} / out {r.get('completion_tokens')})   "
                f"costo stimato: ${cost:.6f}"
            )
            out.append("-" * WIDTH)

    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", help="Run id, a fragment of the log file name, or 'last'.")
    ap.add_argument("--log-dir", default="logs", type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path, help="Write here as well as to stdout.")
    args = ap.parse_args()

    if not args.log_dir.is_dir():
        print(f"no log directory at {args.log_dir}", file=sys.stderr)
        return 1

    logs = sorted(args.log_dir.glob("*.jsonl"))
    if not logs:
        print(f"no logs under {args.log_dir}", file=sys.stderr)
        return 1

    if args.run == "last":
        chosen = max(logs, key=lambda p: p.stat().st_mtime)
    else:
        matches = [p for p in logs if args.run in p.name]
        if not matches:
            print(f"no log matching '{args.run}' under {args.log_dir}", file=sys.stderr)
            return 1
        chosen = matches[-1]

    text = render(chosen)
    print(text, end="")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"\n[scritto in {args.out}]", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

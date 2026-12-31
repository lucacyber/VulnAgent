"""MCP server for the vulnerability management process of Sintesi Digitale S.r.l.

Exposes nine tools over the Model Context Protocol, revision 2026-07-28 as implemented
by the official Python SDK. Four of them write: three to the information-system
database, one to a running production host.

Transports
----------
``stdio``
    The default. The harness spawns the server as a child process; nothing listens on
    the network. This is the right choice for a single-operator console.
``streamable-http``
    For the EC2 deployment, where the harness and the server run on different hosts.
    Revision 2026-07-28 made the protocol stateless, so each call is a self-contained
    HTTP request and the server can sit behind an ordinary load balancer.

Run with ``python -m vulnagent.mcp_server.server --transport streamable-http``.
"""

from __future__ import annotations

import argparse
import logging
import sys

from mcp.server.mcpserver import MCPServer

from vulnagent.config import get_settings
from vulnagent.mcp_server.tools import cmdb, remediation, vulnerabilities

logger = logging.getLogger("vulnagent.mcp")

INSTRUCTIONS = """
This server exposes the vulnerability management process of Sintesi Digitale S.r.l.,
an ICT and cybersecurity consultancy. It covers the chain from detection to remediation:
the CMDB, the vulnerability register fed by Tenable, a deterministic risk engine, and
the two ways a finding can be closed - the vendor patch, or a temporary Shirudo eBPF
shield that blocks the exploitable code path on a running host.

Working rules:

1. Priorities come from risk_prioritize. Report the scores it returns; never estimate a
   priority, a risk score or an SLA yourself.
2. Resolve an asset before acting on it. If an identifier is ambiguous, ask the user
   which host they mean instead of guessing.
3. A Shirudo shield is a mitigation, not a fix. After apply_virtual_patch the finding is
   'mitigated' and the vendor patch still has to be scheduled.
4. apply_virtual_patch and rollback_virtual_patch change a running production system.
   Propose them, state what will change, and let the operator decide.
5. Stay inside this process. Questions about anything other than assets, vulnerabilities,
   risk and remediation are out of scope: say so plainly.
""".strip()


def build_server() -> MCPServer:
    server = MCPServer(
        name="vulnagent-mcp",
        title="Vulnerability Management (Sintesi Digitale)",
        version="1.0.0",
        instructions=INSTRUCTIONS,
    )
    cmdb.register(server)
    vulnerabilities.register(server)
    remediation.register(server)
    return server


def main() -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Run the vulnerability management MCP server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=settings.mcp.transport,
        help="stdio for a local harness, streamable-http for a remote one.",
    )
    parser.add_argument("--host", default=settings.mcp.host)
    parser.add_argument("--port", type=int, default=settings.mcp.port)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    # stdio carries the protocol itself: logs must never go to stdout.
    logging.basicConfig(
        level=args.log_level.upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

    server = build_server()
    if args.transport == "streamable-http":
        server.settings.host = args.host
        server.settings.port = args.port
        logger.info("serving MCP over streamable-http on %s:%s", args.host, args.port)
        server.run(transport="streamable-http")
    else:
        logger.info("serving MCP over stdio")
        server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI entrypoint for knokup."""

from __future__ import annotations

import argparse
import os

from .broker import KnokupBroker
from .mcp_server import KnokupMCPServer
from .server import create_server


def main() -> int:
    p = argparse.ArgumentParser(prog="knokup", description="Multi-channel HITL & zero-trace OTP broker.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--host", default=os.environ.get("KNOKUP_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("KNOKUP_PORT", "8793")))
    sub.add_parser("mcp")
    args = p.parse_args()

    broker = KnokupBroker(default_ttl_seconds=int(os.environ.get("KNOKUP_TTL_SECONDS", "180")))
    if args.cmd == "mcp":
        KnokupMCPServer(broker).serve_stdio()
        return 0
    srv = create_server(broker, host=args.host, port=args.port, api_token=os.environ.get("KNOKUP_API_TOKEN") or None)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

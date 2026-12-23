"""Minimal zero-dependency MCP stdio server for knokup."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .broker import KnokupBroker
from .errors import KnokupError
from .share import ShareApprovalStore

TOOLS: List[Dict[str, Any]] = [
    {"name": "knokup_request_approval", "description": "Create a 1-Tap human approval request (fail-closed TTL).", "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}, "inputSchema": {"type": "object", "properties": {"prompt": {"type": "string"}, "risk": {"type": "string", "enum": ["low", "medium", "high"]}}, "required": ["prompt"], "additionalProperties": False}},
    {"name": "knokup_request_input", "description": "Create a zero-trace one-shot OTP/2FA/CAPTCHA input request.", "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}, "inputSchema": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["otp", "2fa", "captcha", "text"]}, "prompt": {"type": "string"}}, "required": ["kind", "prompt"], "additionalProperties": False}},
    {"name": "knokup_status", "description": "Check request status without exposing sensitive values.", "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}, "inputSchema": {"type": "object", "properties": {"requestId": {"type": "string"}}, "required": ["requestId"], "additionalProperties": False}},
    {"name": "knokup_cancel", "description": "Cancel and wipe a pending request.", "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}, "inputSchema": {"type": "object", "properties": {"requestId": {"type": "string"}}, "required": ["requestId"], "additionalProperties": False}},
    {"name": "knokup_create_share_approval", "description": "Create a one-shot cross-room share approval request bound by RFC 8785 JCS digest.", "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}, "inputSchema": {"type": "object", "properties": {"agent_id": {"type": "string"}, "owner_id": {"type": "string"}, "source_room_id": {"type": "string"}, "target_room_id": {"type": "string"}, "proposed_payload": {"type": "string"}}, "required": ["agent_id", "owner_id", "source_room_id", "target_room_id", "proposed_payload"]}},
    {"name": "knokup_decide_share_approval", "description": "Approve, modify, or deny a pending cross-room share request.", "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}, "inputSchema": {"type": "object", "properties": {"request_id": {"type": "string"}, "decision": {"type": "string", "enum": ["approved", "modified", "denied"]}, "callback_token": {"type": "string"}, "approved_payload": {"type": "string"}, "approved_artifact_ids": {"type": "array", "items": {"type": "string"}}}, "required": ["request_id", "decision"]}},
]


class KnokupMCPServer:
    def __init__(self, broker: KnokupBroker, share_store: Optional[ShareApprovalStore] = None):
        self.broker = broker
        self.share_store = share_store or ShareApprovalStore()

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "notifications/initialized":
            return None
        if method == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "stateless": True,
                    "contractsVersion": "0.2.2",
                    "serverInfo": {
                        "name": "knokup",
                        "version": __version__,
                        "serviceUrn": f"urn:x-sysruna:adapter:sysruna/knokup@{__version__}",
                    },
                    "capabilities": {"tools": {"listChanged": False}, "statelessDiscovery": True},
                    "oauthProtectedResource": "/.well-known/oauth-protected-resource",
                    "tools": TOOLS,
                },
            }
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2026-07-28", "serverInfo": {"name": "knokup", "version": __version__}, "capabilities": {"tools": {}}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                if name == "knokup_request_approval":
                    res = self.broker.create(kind="approval", prompt=str(args["prompt"]), risk=str(args.get("risk") or "medium"))
                    res.pop("callbackToken", None)
                    res.pop("csrfToken", None)
                elif name == "knokup_request_input":
                    res = self.broker.create(kind=str(args["kind"]), prompt=str(args["prompt"]), sensitive=True)
                    res.pop("callbackToken", None)
                    res.pop("csrfToken", None)
                elif name == "knokup_status":
                    res = self.broker.status(str(args["requestId"]))
                elif name == "knokup_cancel":
                    res = self.broker.cancel(str(args["requestId"]))
                elif name == "knokup_create_share_approval":
                    res = self.share_store.create(args)
                    res.pop("callback_token", None)
                elif name == "knokup_decide_share_approval":
                    res = self.share_store.decide(str(args["request_id"]), decision=str(args["decision"]), callback_token=str(args.get("callback_token") or ""), approved_payload=args.get("approved_payload"), approved_artifact_ids=args.get("approved_artifact_ids"))
                else:
                    raise KnokupError(f"Unknown tool: {name}", 404, "unknown_tool")
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(res)}], "isError": False}}
            except KnokupError as exc:
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(exc.to_problem())}], "isError": True}}
        return None if mid is None else {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_message(json.loads(line))
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()

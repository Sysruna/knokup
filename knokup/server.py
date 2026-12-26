"""HTTP API server for knokup (1-Tap HITL, zero-trace OTP, EreOn manifest, RFC 9457)."""

from __future__ import annotations

import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__
from .broker import KnokupBroker
from .errors import KnokupError
from .mcp_server import KnokupMCPServer
from .share import ShareApprovalStore

SHARE_GET_RE = re.compile(r"^/v1/approvals/(shreq_[^/]+)$")
SHARE_ACT_RE = re.compile(r"^/v1/approvals/(shreq_[^/]+)/(decide|consume)$")

REQ_RE = re.compile(r"^/v1/requests/([^/]+)$")
ACT_RE = re.compile(r"^/v1/requests/([^/]+)/(decide|consume|cancel)$")


def build_manifest() -> Dict[str, Any]:
    return {
        "name": "knokup",
        "service_urn": f"urn:x-sysruna:adapter:sysruna/knokup@{__version__}",
        "version": __version__,
        "contracts_version": "0.2.2",
        "mcp_protocol_version": "2026-07-28",
        "status": "public",
        "layer": "hitl",
        "repository": "https://github.com/Sysruna/knokup",
        "license": "Apache-2.0",
        "summary": "Multi-channel HITL approval and zero-trace one-shot 2FA/OTP/CAPTCHA broker.",
        "interfaces": ["http", "mcp"],
        "healthPath": "/health",
        "mcpEndpoint": "/mcp",
        "authModes": ["bearer", "ufq-id", "oauth2.1"],
        "mcpTools": ["knokup_request_approval", "knokup_request_input", "knokup_status", "knokup_cancel", "knokup_create_share_approval", "knokup_decide_share_approval"],
    }


class _KnokupServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: Tuple[str, int], handler_cls, broker: KnokupBroker, *, api_token: Optional[str] = None, ufq_verifier: Optional[Callable[[str, str], bool]] = None):
        self.broker = broker
        self.share_store = ShareApprovalStore()
        self.mcp = KnokupMCPServer(broker, share_store=self.share_store)
        self.api_token = api_token
        self.ufq_verifier = ufq_verifier
        super().__init__(addr, handler_cls)


class KnokupHandler(BaseHTTPRequestHandler):
    server: _KnokupServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, obj: Dict[str, Any], content_type: str = "application/json; charset=utf-8") -> None:
        raw = json.dumps(obj, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 65_536:
            raise KnokupError("Payload too large", 413, "payload_too_large", "Payload Too Large")
        obj = json.loads(self.rfile.read(n).decode("utf-8"))
        if not isinstance(obj, dict):
            raise KnokupError("JSON body must be an object", 400, "invalid_json", "Bad Request")
        return obj

    def _check_auth(self) -> None:
        ufq_id = (self.headers.get("X-UFQ-ID") or "").strip()
        ufq_sess = (self.headers.get("X-UFQ-Session") or "").strip()
        if ufq_id or ufq_sess:
            if self.server.ufq_verifier and self.server.ufq_verifier(ufq_sess, ufq_id):
                return
            raise KnokupError("Invalid UFQ-ID session", 401, "unauthorized", "Unauthorized")
        if self.server.api_token:
            auth = (self.headers.get("Authorization") or "").strip()
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(tok, self.server.api_token):
                raise KnokupError("Authentication required", 401, "unauthorized", "Unauthorized")

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if method == "GET" and path in ("/health", "/healthz"):
                self._send(200, {"ok": True, "service": "knokup", "version": __version__})
                return
            if method == "GET" and path in ("/ready", "/readyz"):
                self._send(200, {"ok": True, "ready": True, "service": "knokup", "version": __version__})
                return
            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send(200, build_manifest())
                return
            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
                host = (self.headers.get("Host") or "localhost").strip()
                self._send(200, {
                    "resource": f"{proto}://{host}",
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["knokup:request", "knokup:status"],
                    "mcp_protocol_version": "2026-07-28",
                    "resource_documentation": "https://github.com/Sysruna/knokup",
                })
                return
            if method == "POST" and path == "/mcp":
                b = self._read_json()
                if b.get("method") != "server/discover":
                    self._check_auth()
                resp = self.server.mcp.handle_message(b)
                self._send(200, resp or {"jsonrpc": "2.0", "result": None})
                return
            if method == "POST" and path == "/v1/approvals/share":
                self._check_auth()
                b = self._read_json()
                self._send(201, self.server.share_store.create(b))
                return
            if method == "GET" and path == "/v1/approvals/pending":
                self._check_auth()
                qs = self.path.split("?", 1)[1] if "?" in self.path else ""
                owner_id = None
                for pair in qs.split("&"):
                    if pair.startswith("owner_id="):
                        owner_id = pair.split("=", 1)[1] or None
                self._send(200, {"items": self.server.share_store.list_pending(owner_id=owner_id)})
                return
            m_sa = SHARE_ACT_RE.match(path)
            if method == "POST" and m_sa:
                rid, act = m_sa.group(1), m_sa.group(2)
                b = self._read_json()
                if act == "decide":
                    tok = str(b.get("callback_token") or b.get("callbackToken") or self.headers.get("X-Knokup-Token") or "")
                    req_tok = bool(tok) or not (self.headers.get("Authorization") or "").lower().startswith("bearer ")
                    if not req_tok:
                        self._check_auth()
                    res = self.server.share_store.decide(
                        rid,
                        decision=str(b.get("decision") or ""),
                        callback_token=tok,
                        require_callback_token=req_tok,
                        approved_payload=b.get("approved_payload"),
                        approved_artifact_ids=b.get("approved_artifact_ids"),
                        vestmd_receipt_digest=b.get("vestmd_receipt_digest"),
                    )
                    self._send(200, res)
                    return
                self._check_auth()
                self._send(200, self.server.share_store.consume(rid))
                return
            m_sg = SHARE_GET_RE.match(path)
            if method == "GET" and m_sg:
                self._check_auth()
                qs = self.path.split("?", 1)[1] if "?" in self.path else ""
                owner_view = "view=public" not in qs
                self._send(200, self.server.share_store.get(m_sg.group(1), owner_view=owner_view))
                return
            if method == "POST" and path == "/v1/requests":
                self._check_auth()
                b = self._read_json()
                res = self.server.broker.create(
                    kind=str(b.get("kind") or "approval"),
                    prompt=str(b.get("prompt") or ""),
                    risk=str(b.get("risk") or "medium"),
                    sensitive=bool(b.get("sensitive", True)),
                    session_id=str(b.get("sessionId") or "default"),
                    ttl_seconds=b.get("ttlSeconds"),
                    batch_id=b.get("batchId"),
                    risk_level=b.get("riskLevel") or b.get("risk_level"),
                    target=b.get("target"),
                    impact=b.get("impact"),
                    rollback=b.get("rollback"),
                    approval_id=b.get("approvalId") or b.get("approval_id"),
                )
                self._send(201, res)
                return
            if method == "GET" and path == "/v1/audit":
                self._check_auth()
                self._send(200, {"entries": self.server.broker.audit_log()})
                return
            m_act = ACT_RE.match(path)
            if method == "POST" and m_act:
                rid, act = m_act.group(1), m_act.group(2)
                b = self._read_json()
                if act == "decide":
                    # Callback token authenticates the 1-Tap human decision
                    res = self.server.broker.decide(
                        rid,
                        action=str(b.get("action") or ""),
                        callback_token=str(b.get("callbackToken") or self.headers.get("X-Knokup-Token") or ""),
                        csrf_token=b.get("csrfToken"),
                        value=b.get("value"),
                    )
                    self._send(200, res)
                    return
                self._check_auth()
                if act == "consume":
                    self._send(200, self.server.broker.consume_input(rid))
                    return
                self._send(200, self.server.broker.cancel(rid))
                return
            m_req = REQ_RE.match(path)
            if method == "GET" and m_req:
                self._check_auth()
                self._send(200, self.server.broker.status(m_req.group(1)))
                return
            raise KnokupError("Not found", 404, "not_found", "Not Found")
        except KnokupError as exc:
            self._send(exc.status, exc.to_problem(path), content_type="application/problem+json; charset=utf-8")
        except Exception:
            err = KnokupError("Internal server error", 500, "internal_error", "Internal Server Error")
            self._send(500, err.to_problem(path), content_type="application/problem+json; charset=utf-8")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")


def create_server(broker: KnokupBroker, host: str = "127.0.0.1", port: int = 8793, **kwargs: Any) -> _KnokupServer:
    return _KnokupServer((host, port), KnokupHandler, broker, **kwargs)

"""Core KnokupBroker: 1-Tap approval, TTL fail-closed, AES-256-GCM zero-trace OTP input, batching, audit."""

from __future__ import annotations

import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional

from .crypto import decrypt_ephemeral, encrypt_ephemeral, generate_ephemeral_key, sha256_hex, timing_safe_equal, zero_wipe
from .errors import KnokupError

VALID_RISK = {"low", "medium", "high"}
VALID_KINDS = {"approval", "otp", "2fa", "captcha", "text"}


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class RateLimiter:
    def __init__(self, max_events: int = 20, window_seconds: int = 60):
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, bucket: str, now: float) -> bool:
        with self._lock:
            q = self._buckets[bucket]
            cutoff = now - self.window_seconds
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_events:
                return False
            q.append(now)
            return True


@dataclass
class KnockRecord:
    request_id: str
    kind: str
    prompt: str
    risk: str
    sensitive: bool
    session_id: str
    expires_at: float
    callback_token_hash: str
    csrf_token_hash: str
    status: str = "pending"  # pending | approved | denied | edited | consumed | expired | cancelled
    decision: Optional[str] = None
    _nonce: Optional[bytearray] = None
    _ciphertext: Optional[bytearray] = None
    batch_id: Optional[str] = None
    created_at: float = 0.0
    resolved_at: Optional[float] = None
    extra_meta: Dict[str, Any] = field(default_factory=dict)


NotifierFn = Callable[[Dict[str, Any]], None]


class KnokupBroker:
    """Zero-trace HITL approval & ephemeral input broker."""

    def __init__(
        self,
        *,
        default_ttl_seconds: int = 180,
        rate_limit_max: int = 20,
        rate_limit_window: int = 60,
        notifiers: Optional[List[NotifierFn]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.default_ttl_seconds = default_ttl_seconds
        self.clock = clock
        self._key = generate_ephemeral_key()
        self._lock = threading.RLock()
        self._requests: Dict[str, KnockRecord] = {}
        self._audit: List[Dict[str, Any]] = []
        self._notifiers = list(notifiers or [])
        self._limiter = RateLimiter(rate_limit_max, rate_limit_window)

    def _wipe_record(self, rec: KnockRecord) -> None:
        zero_wipe(rec._nonce)
        zero_wipe(rec._ciphertext)
        rec._nonce = None
        rec._ciphertext = None

    def _expire_if_needed(self, rec: KnockRecord) -> None:
        now = self.clock()
        if rec.status in ("pending", "approved", "edited") and now >= rec.expires_at:
            self._wipe_record(rec)
            # Fail-closed: unanswered requests become expired/denied
            rec.status = "expired"
            rec.decision = "denied"
            self._record_audit(rec.request_id, "ttl.expire", "deny", "fail_closed_expired")

    def _record_audit(self, request_id: str, action: str, outcome: str, reason: str = "") -> None:
        # Strict zero-leak rule: never accept or store OTP/2FA/token values in audit entries.
        self._audit.append(
            {
                "ts": _utc_iso(self.clock()),
                "requestId": request_id,
                "action": action,
                "outcome": outcome,
                "reason": reason[:120],
            }
        )
        if len(self._audit) > 500:
            del self._audit[:-500]

    def create(
        self,
        *,
        kind: str,
        prompt: str,
        risk: str = "medium",
        sensitive: bool = True,
        session_id: str = "default",
        ttl_seconds: Optional[int] = None,
        batch_id: Optional[str] = None,
        risk_level: Optional[str] = None,
        target: Optional[str] = None,
        impact: Optional[str] = None,
        rollback: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if kind not in VALID_KINDS:
            raise KnokupError(f"Invalid kind: {kind}", 400, "invalid_kind")
        if risk not in VALID_RISK:
            raise KnokupError(f"Invalid risk tier: {risk}", 400, "invalid_risk")
        now = self.clock()
        ttl = max(5, min(int(ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds), 900))
        rid = f"knk_{secrets.token_hex(8)}"
        callback_tok = f"cb_{secrets.token_urlsafe(24)}"
        csrf_tok = f"csrf_{secrets.token_urlsafe(16)}"
        rec = KnockRecord(
            request_id=rid,
            kind=kind,
            prompt=prompt,
            risk=risk,
            sensitive=bool(sensitive or kind in ("otp", "2fa", "captcha")),
            session_id=session_id,
            expires_at=now + ttl,
            callback_token_hash=sha256_hex(callback_tok),
            csrf_token_hash=sha256_hex(csrf_tok),
            batch_id=batch_id,
            created_at=now,
            extra_meta={
                k: v
                for k, v in (
                    ("riskLevel", str(risk_level).upper() if risk_level else ("L3" if risk == "high" else ("L2" if risk == "medium" else "L1"))),
                    ("target", str(target)[:200] if target else None),
                    ("impact", str(impact)[:300] if impact else None),
                    ("rollback", str(rollback)[:300] if rollback else None),
                    ("approvalId", str(approval_id).strip() if approval_id else (f"ap_{rid[4:]}" if (risk == "high" or str(risk_level or "").upper() == "L3") else None)),
                )
                if v is not None
            },
        )
        with self._lock:
            self._requests[rid] = rec
            self._record_audit(rid, "request.create", "pending", f"kind={kind},risk={risk}")
            card = self.status(rid)
        for notify in self._notifiers:
            try:
                notify({**card, "oneTimeToken": callback_tok})
            except Exception:
                pass
        return {**card, "callbackToken": callback_tok, "csrfToken": csrf_tok}

    def decide(
        self,
        request_id: str,
        *,
        action: str,  # approve | deny | edit
        callback_token: str,
        csrf_token: Optional[str] = None,
        value: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = self.clock()
        if not self._limiter.check(f"decide:{request_id}", now):
            raise KnokupError("Too many attempts", 429, "rate_limited", "Too Many Requests")
        with self._lock:
            rec = self._requests.get(request_id)
            if not rec:
                raise KnokupError("Request not found", 404, "not_found", "Not Found")
            self._expire_if_needed(rec)
            if rec.status != "pending":
                self._record_audit(request_id, "request.decide", "deny", f"replay_or_closed:{rec.status}")
                raise KnokupError("Request already resolved or expired", 409, "already_resolved", "Conflict")
            if not timing_safe_equal(sha256_hex(callback_token), rec.callback_token_hash):
                self._record_audit(request_id, "request.decide", "deny", "invalid_callback_token")
                raise KnokupError("Invalid callback token", 403, "forbidden", "Forbidden")
            if csrf_token is not None and not timing_safe_equal(sha256_hex(csrf_token), rec.csrf_token_hash):
                self._record_audit(request_id, "request.decide", "deny", "invalid_csrf_token")
                raise KnokupError("Invalid CSRF token", 403, "forbidden", "Forbidden")

            # Invalidate callback token immediately (single-use)
            rec.callback_token_hash = ""
            rec.resolved_at = now

            if action == "deny":
                self._wipe_record(rec)
                rec.status = "denied"
                rec.decision = "denied"
                self._record_audit(request_id, "request.decide", "denied", "human_denied")
            elif action in ("approve", "edit"):
                rec.status = "approved" if action == "approve" else "edited"
                rec.decision = action
                if value is not None:
                    aad = f"knokup:{request_id}".encode("utf-8")
                    nonce, ct = encrypt_ephemeral(self._key, value, aad)
                    rec._nonce = nonce
                    rec._ciphertext = ct
                self._record_audit(request_id, "request.decide", rec.decision, "human_confirmed")
            else:
                raise KnokupError(f"Invalid action: {action}", 400, "invalid_action")

            return self.status(request_id)

    def consume_input(self, request_id: str) -> Dict[str, Any]:
        """Single-use read: decrypts ephemeral input and immediately zero-wipes ciphertext & nonce."""
        with self._lock:
            rec = self._requests.get(request_id)
            if not rec:
                raise KnokupError("Request not found", 404, "not_found", "Not Found")
            self._expire_if_needed(rec)
            if rec.status not in ("approved", "edited"):
                raise KnokupError("No consumable value available", 409, "not_ready", "Conflict")
            val: Optional[str] = None
            if rec._nonce is not None and rec._ciphertext is not None:
                aad = f"knokup:{request_id}".encode("utf-8")
                val = decrypt_ephemeral(self._key, rec._nonce, rec._ciphertext, aad)
            self._wipe_record(rec)
            rec.status = "consumed"
            self._record_audit(request_id, "request.consume", "consumed", "zero_wiped")
            return {
                "receiptId": f"rcpt_{rec.request_id}",
                "requestId": rec.request_id,
                "decision": rec.decision,
                "hasValue": val is not None,
                "value": val,
                "wiped": True,
            }

    def cancel(self, request_id: str) -> Dict[str, Any]:
        with self._lock:
            rec = self._requests.get(request_id)
            if not rec:
                raise KnokupError("Request not found", 404, "not_found", "Not Found")
            self._wipe_record(rec)
            rec.callback_token_hash = ""
            rec.status = "cancelled"
            rec.decision = "denied"
            self._record_audit(request_id, "request.cancel", "cancelled", "cancelled")
            return self.status(request_id)

    def status(self, request_id: str) -> Dict[str, Any]:
        with self._lock:
            rec = self._requests.get(request_id)
            if not rec:
                raise KnokupError("Request not found", 404, "not_found", "Not Found")
            self._expire_if_needed(rec)
            return {
                "requestId": rec.request_id,
                "kind": rec.kind,
                "prompt": rec.prompt,
                "risk": rec.risk,
                "sensitive": rec.sensitive,
                "sessionId": rec.session_id,
                "batchId": rec.batch_id,
                **rec.extra_meta,
                "status": rec.status,
                "decision": rec.decision,
                "hasEncryptedValue": rec._ciphertext is not None,
                "expiresAt": _utc_iso(rec.expires_at),
            }

    def audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._audit[-max(1, min(limit, 500)) :])

# SPDX-License-Identifier: Apache-2.0
"""RFC-001 (v2) Cross-Room Share Approval Store with JCS Digest Binding & Zero-Leak Brefin Push."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .crypto import sha256_hex, timing_safe_equal
from .errors import KnokupError


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def compute_share_digest(payload_text: str, artifacts: Optional[List[Dict[str, Any]]] = None) -> str:
    norm_art = sorted(
        [
            {"artifact_id": str(a.get("artifact_id") or ""), "sha256": str(a.get("sha256") or "")}
            for a in (artifacts or [])
        ],
        key=lambda x: (x["artifact_id"], x["sha256"]),
    )
    canonical = json.dumps(
        {"artifacts": norm_art, "payload": str(payload_text or "")},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class ShareApprovalRecord:
    request_id: str
    agent_id: str
    owner_id: str
    source_room_id: str
    target_room_id: str
    target_room_title: str
    trigger_kind: str
    owner_present_in_target: bool
    target_is_private_only: bool
    mem_ids: List[str]
    proposed_artifacts: List[Dict[str, str]]
    proposed_payload: str
    payload_digest: str
    expires_at_ts: float
    callback_token_hash: str
    decision: str = "pending"
    approved_payload: Optional[str] = None
    approved_artifact_ids: List[str] = field(default_factory=list)
    approved_payload_digest: Optional[str] = None
    decided_at_ts: Optional[float] = None
    consumed_at_ts: Optional[float] = None
    vestmd_receipt_digest: Optional[str] = None

    def to_owner_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "agent_id": self.agent_id,
            "owner_id": self.owner_id,
            "source_room_id": self.source_room_id,
            "target_room_id": self.target_room_id,
            "target_room_title": self.target_room_title,
            "trigger_kind": self.trigger_kind,
            "owner_present_in_target": self.owner_present_in_target,
            "target_is_private_only": self.target_is_private_only,
            "mem_ids": list(self.mem_ids),
            "proposed_artifacts": list(self.proposed_artifacts),
            "proposed_payload": self.proposed_payload,
            "approved_payload": self.approved_payload,
            "approved_artifact_ids": list(self.approved_artifact_ids),
            "payload_digest": self.payload_digest,
            "approved_payload_digest": self.approved_payload_digest,
            "scope": "one_shot",
            "expires_at": _utc_iso(self.expires_at_ts),
            "decision": self.decision,
            "decided_at": _utc_iso(self.decided_at_ts) if self.decided_at_ts else None,
            "consumed_at": _utc_iso(self.consumed_at_ts) if self.consumed_at_ts else None,
            "vestmd_receipt_digest": self.vestmd_receipt_digest,
        }

    def to_public_waiting_dict(self) -> Dict[str, Any]:
        """Invariant I4: zero-leak waiting representation for non-owner observers."""
        return {
            "request_id": self.request_id,
            "status": "neutral_waiting" if self.decision == "pending" else self.decision,
            "scope": "one_shot",
            "expires_at": _utc_iso(self.expires_at_ts),
        }


class ShareApprovalStore:
    def __init__(
        self,
        *,
        default_ttl_seconds: int = 180,
        clock: Callable[[], float] = time.time,
        brefin_push_fn: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.default_ttl_seconds = default_ttl_seconds
        self.clock = clock
        self._brefin_push_fn = brefin_push_fn
        self._lock = threading.RLock()
        self._items: Dict[str, ShareApprovalRecord] = {}
        self.notifications_sent: List[Dict[str, Any]] = []

    def _expire_if_needed(self, rec: ShareApprovalRecord) -> None:
        now = self.clock()
        if rec.decision in ("pending", "approved", "modified") and rec.consumed_at_ts is None and now >= rec.expires_at_ts:
            rec.decision = "timeout"
            rec.callback_token_hash = ""
            rec.approved_payload = None
            rec.approved_artifact_ids = []

    def _push_brefin_zero_leak(self, rec: ShareApprovalRecord) -> None:
        # Invariant I4: NEVER send source_room_id, mem_ids, or proposed_payload.
        notice = {
            "request_id": rec.request_id,
            "owner_id": rec.owner_id,
            "target_room_id": rec.target_room_id,
            "target_room_title": rec.target_room_title or "Room",
            "kind": "share_approval",
            "urgent": not rec.owner_present_in_target,
            "expires_at": _utc_iso(rec.expires_at_ts),
        }
        self.notifications_sent.append(notice)
        if self._brefin_push_fn:
            try:
                self._brefin_push_fn(notice)
            except Exception:
                pass
            return
        brefin_url = os.environ.get("BREFIN_URL", "").strip().rstrip("/")
        if not brefin_url:
            return
        req = urllib.request.Request(
            f"{brefin_url}/v1/notifications/share-request",
            data=json.dumps(notice).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.5):
                pass
        except Exception:
            pass

    def create(self, data: Dict[str, Any]) -> Dict[str, Any]:
        src = str(data.get("source_room_id") or "").strip()
        dst = str(data.get("target_room_id") or "").strip()
        agent_id = str(data.get("agent_id") or "").strip()
        owner_id = str(data.get("owner_id") or "").strip()
        payload = str(data.get("proposed_payload") or "")[:1000]
        if not src or not dst or not agent_id or not owner_id:
            raise KnokupError("source_room_id, target_room_id, agent_id, owner_id are required", 400, "invalid_request")
        trigger = str(data.get("trigger_kind") or "agent_proactive")
        if trigger not in ("owner_explicit_pull", "agent_proactive"):
            raise KnokupError("Invalid trigger_kind", 400, "invalid_trigger_kind")
        artifacts_in = []
        for a in (data.get("proposed_artifacts") or []):
            aid = str(a.get("artifact_id") or "").strip()
            sha = str(a.get("sha256") or "").strip()
            fn = str(a.get("filename") or aid)[:255]
            if aid and sha.startswith("sha256:") and len(sha) == 71:
                artifacts_in.append({"artifact_id": aid, "filename": fn, "sha256": sha})
        digest = str(data.get("payload_digest") or "").strip() or compute_share_digest(payload, artifacts_in)
        ttl = max(10, min(int(data.get("ttl_seconds") or self.default_ttl_seconds), 900))
        rid = str(data.get("request_id") or "").strip()
        if not rid.startswith("shreq_"):
            rid = "shreq_" + secrets.token_hex(8)
        cb_tok = secrets.token_urlsafe(24)
        now = self.clock()
        rec = ShareApprovalRecord(
            request_id=rid,
            agent_id=agent_id,
            owner_id=owner_id,
            source_room_id=src,
            target_room_id=dst,
            target_room_title=str(data.get("target_room_title") or "")[:120],
            trigger_kind=trigger,
            owner_present_in_target=bool(data.get("owner_present_in_target", False)),
            target_is_private_only=bool(data.get("target_is_private_only", False)),
            mem_ids=[str(m) for m in (data.get("mem_ids") or [])],
            proposed_artifacts=artifacts_in,
            proposed_payload=payload,
            payload_digest=digest,
            expires_at_ts=now + ttl,
            callback_token_hash=sha256_hex(cb_tok),
        )
        with self._lock:
            self._items[rid] = rec
        if not rec.owner_present_in_target:
            self._push_brefin_zero_leak(rec)
        out = rec.to_owner_dict()
        out["callback_token"] = cb_tok
        return out

    def list_pending(self, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with self._lock:
            for rec in self._items.values():
                self._expire_if_needed(rec)
                if rec.decision == "pending" and (not owner_id or rec.owner_id == owner_id):
                    out.append(rec.to_owner_dict())
        return out

    def get(self, request_id: str, *, owner_view: bool = True) -> Dict[str, Any]:
        with self._lock:
            rec = self._items.get(request_id)
            if not rec:
                raise KnokupError("Share approval request not found", 404, "not_found")
            self._expire_if_needed(rec)
            return rec.to_owner_dict() if owner_view else rec.to_public_waiting_dict()

    def decide(
        self,
        request_id: str,
        *,
        decision: str,
        callback_token: str = "",
        require_callback_token: bool = True,
        approved_payload: Optional[str] = None,
        approved_artifact_ids: Optional[List[str]] = None,
        vestmd_receipt_digest: Optional[str] = None,
    ) -> Dict[str, Any]:
        if decision not in ("approved", "modified", "denied"):
            raise KnokupError("decision must be approved, modified, or denied", 400, "invalid_decision")
        with self._lock:
            rec = self._items.get(request_id)
            if not rec:
                raise KnokupError("Share approval request not found", 404, "not_found")
            self._expire_if_needed(rec)
            if rec.decision != "pending":
                raise KnokupError(f"Request already resolved ({rec.decision})", 409, "already_resolved")
            if require_callback_token and (not rec.callback_token_hash or not timing_safe_equal(sha256_hex(callback_token), rec.callback_token_hash)):
                raise KnokupError("Invalid callback token", 403, "invalid_callback_token")

            now = self.clock()
            rec.decided_at_ts = now
            rec.callback_token_hash = ""
            if decision == "denied":
                rec.decision = "denied"
                rec.approved_payload = None
                rec.approved_artifact_ids = []
                return rec.to_owner_dict()

            final_text = rec.proposed_payload if approved_payload is None else str(approved_payload)[:1000]
            available = {a["artifact_id"]: a for a in rec.proposed_artifacts}
            if approved_artifact_ids is None:
                final_ids = list(available.keys())
            else:
                bad = [aid for aid in approved_artifact_ids if aid not in available]
                if bad:
                    raise KnokupError("Unknown artifact_id in approved_artifact_ids", 400, "invalid_artifact_id")
                final_ids = list(dict.fromkeys(str(x) for x in approved_artifact_ids))
            final_arts = [available[aid] for aid in final_ids]
            rec.decision = "modified" if (final_text != rec.proposed_payload or len(final_ids) != len(available)) else "approved"
            rec.approved_payload = final_text
            rec.approved_artifact_ids = final_ids
            rec.approved_payload_digest = compute_share_digest(final_text, final_arts)
            if vestmd_receipt_digest:
                rec.vestmd_receipt_digest = str(vestmd_receipt_digest)
            return rec.to_owner_dict()

    def consume(self, request_id: str) -> Dict[str, Any]:
        with self._lock:
            rec = self._items.get(request_id)
            if not rec:
                raise KnokupError("Share approval request not found", 404, "not_found")
            self._expire_if_needed(rec)
            if rec.consumed_at_ts is not None:
                raise KnokupError("Share approval already consumed", 409, "already_consumed")
            if rec.decision not in ("approved", "modified"):
                raise KnokupError(f"Share approval not granted ({rec.decision})", 403, "not_approved")
            rec.consumed_at_ts = self.clock()
            out = rec.to_owner_dict()
            out["approved_artifacts"] = [a for a in rec.proposed_artifacts if a["artifact_id"] in rec.approved_artifact_ids]
            out["consumed"] = True
            return out

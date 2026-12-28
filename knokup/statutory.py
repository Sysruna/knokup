# SPDX-License-Identifier: Apache-2.0
"""Zero-second statutory national-ID interception forcing direct browser takeover."""
from __future__ import annotations
import re
from typing import Any

_RRN_RE = re.compile(r"\b\d{6}-[1-4]\d{6}\b")

def detect_statutory_id(text: str) -> bool:
    return bool(_RRN_RE.search(str(text or "")))

def enforce_zero_retention_takeover(payload: str) -> dict[str, Any]:
    if detect_statutory_id(payload):
        # Never echo or retain payload bytes
        return {
            "takeoverRequired": True,
            "retentionSeconds": 0,
            "reason": "statutory_national_id_detected",
            "mode": "direct_browser_takeover",
        }
    return {"takeoverRequired": False, "retentionSeconds": None}

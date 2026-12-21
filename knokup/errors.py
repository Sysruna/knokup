"""RFC 9457 Problem Details error type for knokup."""

from __future__ import annotations

from typing import Any, Dict


class KnokupError(Exception):
    def __init__(self, detail: str, status: int = 400, code: str = "bad_request", title: str = "Request Error"):
        super().__init__(detail)
        self.detail = detail
        self.status = status
        self.code = code
        self.title = title

    def to_problem(self, instance: str = "") -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "type": f"https://schemas.sysruna.com/errors/{self.code}",
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "code": self.code,
        }
        if instance:
            body["instance"] = instance
        return body

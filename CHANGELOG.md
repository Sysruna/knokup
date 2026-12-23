# Changelog — knokup


## [0.3.0] - 2026-12-24

- RFC-001 (v2) cross-room share approval broker (`knokup/share.py`, `POST /v1/approvals/share`, `GET /v1/approvals/pending`, `POST /v1/approvals/{id}/{decide,consume}`, text edit & artifact subset filtering, zero-leak `BREFIN_URL` push, MCP tools).
- Synced `schemas/contracts/contracts.lock.json` with RFC-001 (v2) `v0.3.0` wire schemas (base `0.2.2` contracts unchanged).

## [0.2.2-hardening] - 2026-12-22
- Added `GET /ready` (`/readyz`) readiness probe and FastMCP-style MCP tool `annotations`.
- Refreshed `Sysruna` 18-module ecosystem cross-references (`toolskim`, `memseal`, `sigpass`, `clearsip`).


## [0.1.0] - 2026-12-21

### Added
- Initial public open-source release under Apache-2.0.
- 1-Tap approval/deny/edit, fail-closed TTL, AES-256-GCM zero-trace OTP/2FA/CAPTCHA input wiping, anti-replay tokens, HTTP API, MCP stdio server, and RFC 9457 errors.

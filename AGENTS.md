# AGENTS.md — Sysruna/knokup

Machine-readable guide for AI coding & integration agents working with `Sysruna/knokup` (`v0.3.0`, Apache-2.0, interfaces: `http, mcp`).

## Discovery & Surface
- `manifest/sysruna-service.json` — Machine-readable service manifest (`contracts_version: 0.2.2`, layer: `hitl`)
- `llms.txt` — LLM/agent discovery index
- `GET /health` — Liveness probe
- `POST /mcp` — Stateless MCP `2026-07-28` (`tools/list`: knokup_request_approval, knokup_request_input, knokup_status, knokup_cancel)
- Ecosystem Onboarding: `GET /v1/onboarding/capabilities` (`Sysruna/ereon`) · `GET /api/onboarding/capabilities` (`Sysruna/syncdok`)

## Hard Rules
- **Immutable Contracts**: Never modify `schemas/contracts/*` or `contracts.lock.json` (`0.2.2`).
- **ToS Compliance**: Tier 0 (`browser-cookie`, `session-scrape`, `oauth-proxy`) is strictly prohibited across all Sysruna modules.
- **Zero-Secret Hygiene**: Never commit tokens, private IPs, or local credentials.
- **Fail-Closed & DCO**: Default to safe denial on unknown inputs; commit with `git commit -s` (`Signed-off-by:`).

## Local Verification
```bash
python3 tools/verify_contracts.py
python3 -m unittest discover -s tests -v
```

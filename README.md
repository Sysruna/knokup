# knokup

> **Multi-channel HITL approval & one-shot 2FA/OTP/CAPTCHA broker for AI agents** — knock the human, get a 1-Tap decision or ephemeral input, leave zero trace.

[![CI](https://github.com/Sysruna/knokup/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/knokup/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Why `knokup`?

When an AI agent hits a high-stakes step (payment, deletion, outbound send, 2FA, OTP, CAPTCHA), `knokup` pauses the action, knocks the human across pluggable channels (webhook, Web Push, Telegram/Discord, EreOn UI card), and cleans up completely:

- **1-Tap approve / deny / edit**: risk-tiered (`low`/`medium`/`high`) with optional `batchId` grouping to prevent approval fatigue.
- **Fail-closed TTL**: unanswered requests automatically expire to `denied`.
- **Zero-trace ephemeral input**: OTP/2FA/CAPTCHA payloads are encrypted with `AES-256-GCM` in memory, returned once via `consume`, and **immediately zero-wiped**.
- **Anti-replay & zero-leak**: single-use signed callback tokens, optional CSRF verification, `hmac.compare_digest` checks, sliding-window rate limits, and zero-leak audit logs.
- **Ecosystem boundaries**: relies on [`Sysruna/ufq-id`](https://github.com/Sysruna/ufq-id) for caller identity, [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd) for policy decisions, and [`Sysruna/safedok`](https://github.com/Sysruna/safedok) for persistent secrets (never stored in `knokup`).

## Quickstart & Tests

```bash
pip install -r requirements.txt
python3 -m py_compile knokup/*.py tests/*.py
python3 -m unittest discover -s tests -v
knokup serve --host 127.0.0.1 --port 8793
```

## License

Licensed under the [Apache License 2.0](LICENSE).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (`v0.2.2`)

This repository is part of the modular, standalone-first **[Sysruna](https://github.com/Sysruna)** ecosystem (`Apache-2.0`, byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts, stateless MCP `2026-07-28`):

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim)
- **Memory & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive)
- **Execution, Browser, Voice & HITL**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup)
- **Orchestration & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker)

## RFC-001 (v2) Compatibility (`v0.3.0`)

RFC-001 (v2) cross-room share approval broker (`knokup/share.py`, `POST /v1/approvals/share`, `GET /v1/approvals/pending`, `POST /v1/approvals/{id}/{decide,consume}`, text edit & artifact subset filtering, zero-leak `BREFIN_URL` push, MCP tools).

---

Homepage: https://www.sysruna.com

<p align="center">
  <img src="./assets/banner.svg" alt="knokup — 1-Tap HITL & Zero-Trace OTP Broker" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/knokup/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/knokup/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/knokup/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/Release-v0.3.0-6366f1?style=flat-square" alt="Release v0.3.0" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/knokup"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fknokup-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# knokup

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/knokup)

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
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->

## RFC-001 (v2) Compatibility (`v0.3.0`)

RFC-001 (v2) cross-room share approval broker (`knokup/share.py`, `POST /v1/approvals/share`, `GET /v1/approvals/pending`, `POST /v1/approvals/{id}/{decide,consume}`, text edit & artifact subset filtering, zero-leak `BREFIN_URL` push, MCP tools).

---

Homepage: https://www.sysruna.com

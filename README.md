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

# Contributing to `knokup`

1. Never persist OTP/2FA/CAPTCHA inputs on disk or in audit logs.
2. Keep TTL expiration fail-closed (`denied`).
3. Sign off every commit with `git commit -s` (DCO 1.1).

```bash
python3 -m py_compile knokup/*.py tests/*.py
python3 -m unittest discover -s tests -v
```

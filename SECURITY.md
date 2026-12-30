# Security Policy — `knokup`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/knokup/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/knokup)

Open a **private security advisory** on GitHub. Do not disclose vulnerabilities in public issues.

- OTP/2FA/CAPTCHA inputs and callback tokens are never written to logs, errors, or audit records.
- Ephemeral ciphertext/nonces are zero-wiped immediately on `consume`, `cancel`, `deny`, or TTL expiration.
- All token checks use constant-time `hmac.compare_digest`.

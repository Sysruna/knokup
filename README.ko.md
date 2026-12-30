# Sysruna / knokup

다중 채널 1-Tap HITL 승인 및 일회용 2FA/OTP/CAPTCHA 무흔적 브로커(`:8793`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/knokup?lang=ko)

## 핵심 기능
- 1-Tap 사람 승인(HITL) 및 Fail-Closed TTL 브로커
- `AES-256-GCM` 기반 무흔적 임시 OTP/2FA/CAPTCHA 중계
- L3 위험 메타데이터 및 JCS 페이로드 다이제스트 바인딩

## 빠른 시작
```bash
git clone https://github.com/Sysruna/knokup.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.

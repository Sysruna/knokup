import json
import threading
import unittest
import urllib.error
import urllib.request

from knokup.broker import KnokupBroker
from knokup.errors import KnokupError
from knokup.server import create_server


class KnokupTestSuite(unittest.TestCase):
    def test_one_tap_approval_and_replay_block(self) -> None:
        t = [1000.0]
        b = KnokupBroker(default_ttl_seconds=60, clock=lambda: t[0])
        req = b.create(kind="approval", prompt="Approve production deploy", risk="high")
        rid = req["requestId"]
        cb = req["callbackToken"]
        csrf = req["csrfToken"]

        dec = b.decide(rid, action="approve", callback_token=cb, csrf_token=csrf)
        self.assertEqual(dec["status"], "approved")

        # Replay with same callback token must fail
        with self.assertRaises(KnokupError) as ctx:
            b.decide(rid, action="deny", callback_token=cb, csrf_token=csrf)
        self.assertEqual(ctx.exception.status, 409)

    def test_ttl_expiry_fail_closed(self) -> None:
        t = [1000.0]
        b = KnokupBroker(default_ttl_seconds=10, clock=lambda: t[0])
        req = b.create(kind="otp", prompt="Enter 2FA code", risk="high")
        rid = req["requestId"]
        t[0] += 11
        st = b.status(rid)
        self.assertEqual(st["status"], "expired")
        self.assertEqual(st["decision"], "denied")

    def test_one_shot_otp_aes_gcm_zero_trace_and_no_log_leak(self) -> None:
        b = KnokupBroker(default_ttl_seconds=60)
        req = b.create(kind="otp", prompt="Enter 6-digit OTP")
        rid = req["requestId"]
        otp_val = "987654-DEMO-OTP"
        b.decide(rid, action="approve", callback_token=req["callbackToken"], csrf_token=req["csrfToken"], value=otp_val)

        # Status & audit must NEVER contain plaintext OTP
        self.assertNotIn(otp_val, json.dumps(b.status(rid)))
        self.assertNotIn(otp_val, json.dumps(b.audit_log()))

        # First consume returns value and wipes memory immediately
        rcpt = b.consume_input(rid)
        self.assertTrue(rcpt["wiped"])
        self.assertEqual(rcpt["value"], otp_val)

        # Second consume fails
        with self.assertRaises(KnokupError):
            b.consume_input(rid)

    def test_http_manifest_and_rfc9457(self) -> None:
        b = KnokupBroker()
        srv = create_server(b, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/.well-known/sysruna-service.json", timeout=5) as resp:
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["name"], "knokup")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/requests/missing", timeout=5)
            self.assertEqual(ctx.exception.code, 404)
            self.assertIn("application/problem+json", ctx.exception.headers.get("Content-Type", ""))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

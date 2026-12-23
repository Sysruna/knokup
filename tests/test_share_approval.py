# SPDX-License-Identifier: Apache-2.0
import json
import threading
import unittest
import urllib.error
import urllib.request

from knokup.broker import KnokupBroker
from knokup.server import create_server


class TestKnokupShareApproval(unittest.TestCase):
    def setUp(self):
        self.broker = KnokupBroker(default_ttl_seconds=60)
        self.srv = create_server(self.broker, host="127.0.0.1", port=0)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _req(self, method: str, path: str, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data,
            headers={"Content-Type": "application/json"} if body is not None else {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_create_modify_subset_and_single_use_consume(self):
        st, created = self._req("POST", "/v1/approvals/share", {
            "agent_id": "agt_leo",
            "owner_id": "usr_owner",
            "source_room_id": "rm_dev00001",
            "target_room_id": "rm_ext00001",
            "target_room_title": "External Team",
            "owner_present_in_target": False,
            "target_is_private_only": False,
            "mem_ids": ["mem_12345678"],
            "proposed_payload": "DB outage error 502 on internal secret node",
            "proposed_artifacts": [
                {"artifact_id": "art_ok", "filename": "summary.txt", "sha256": "sha256:" + "1" * 64},
                {"artifact_id": "art_priv", "filename": "secrets.log", "sha256": "sha256:" + "2" * 64},
            ],
        })
        self.assertEqual(st, 201)
        rid = created["request_id"]
        cb = created["callback_token"]

        st, pub = self._req("GET", f"/v1/approvals/{rid}?view=public")
        self.assertEqual(st, 200)
        self.assertEqual(pub["status"], "neutral_waiting")
        self.assertNotIn("source_room_id", pub)
        self.assertNotIn("proposed_payload", pub)

        sent = self.srv.share_store.notifications_sent
        self.assertEqual(len(sent), 1)
        self.assertNotIn("source_room_id", sent[0])
        self.assertNotIn("proposed_payload", sent[0])
        self.assertTrue(sent[0]["urgent"])

        st, decided = self._req("POST", f"/v1/approvals/{rid}/decide", {
            "decision": "modified",
            "callback_token": cb,
            "approved_payload": "Service experienced transient 502",
            "approved_artifact_ids": ["art_ok"],
        })
        self.assertEqual(st, 200)
        self.assertEqual(decided["decision"], "modified")
        self.assertEqual(decided["approved_artifact_ids"], ["art_ok"])
        self.assertNotEqual(decided["approved_payload_digest"], decided["payload_digest"])

        st, cons = self._req("POST", f"/v1/approvals/{rid}/consume", {})
        self.assertEqual(st, 200)
        self.assertEqual([a["artifact_id"] for a in cons["approved_artifacts"]], ["art_ok"])

        st, _ = self._req("POST", f"/v1/approvals/{rid}/consume", {})
        self.assertEqual(st, 409)


if __name__ == "__main__":
    unittest.main()

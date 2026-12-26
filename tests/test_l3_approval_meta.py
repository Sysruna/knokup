import unittest

from knokup.broker import KnokupBroker


class L3ApprovalMetaTest(unittest.TestCase):
    def test_l3_request_populates_target_impact_rollback_and_approval_id(self):
        b = KnokupBroker()
        res = b.create(
            kind="approval",
            prompt="Delete staging cache",
            risk="high",
            risk_level="L3",
            target="staging-cache",
            impact="Clears temporary cache entries",
            rollback="Rebuild cache on next request",
        )
        self.assertEqual(res["riskLevel"], "L3")
        self.assertEqual(res["target"], "staging-cache")
        self.assertEqual(res["impact"], "Clears temporary cache entries")
        self.assertEqual(res["rollback"], "Rebuild cache on next request")
        self.assertTrue(res["approvalId"].startswith("ap_"))

        # Audit log must still never leak callbackToken
        audit_blob = str(b.audit_log())
        self.assertNotIn(res["callbackToken"], audit_blob)


if __name__ == "__main__":
    unittest.main()

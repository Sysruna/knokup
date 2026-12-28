import unittest
from knokup.statutory import detect_statutory_id, enforce_zero_retention_takeover

class StatutoryTakeoverTests(unittest.TestCase):
    def test_detects_rrn_and_never_echoes(self):
        sample = "id 900101-1234567"
        self.assertTrue(detect_statutory_id(sample))
        res = enforce_zero_retention_takeover(sample)
        self.assertTrue(res["takeoverRequired"])
        self.assertEqual(res["retentionSeconds"], 0)
        self.assertNotIn("900101", str(res))
    def test_normal_text_allowed(self):
        self.assertFalse(enforce_zero_retention_takeover("order 12345")["takeoverRequired"])

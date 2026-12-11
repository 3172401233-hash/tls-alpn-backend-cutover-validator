import unittest

from tls_alpn_backend_cutover_validator.legacy import run_legacy_incident


class LegacyNegativeControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_legacy_incident()

    def test_legacy_reproduces_every_required_symptom(self) -> None:
        self.assertTrue(self.report["reproduced"], self.report["symptom_checks"])
        counters = self.report["counters"]
        self.assertGreaterEqual(counters["cross_tenant_address_reuse"], 1)
        self.assertGreaterEqual(counters["session_cross_tenant_reuse"], 1)
        self.assertGreaterEqual(counters["stale_config_restore"], 1)
        self.assertGreaterEqual(counters["silent_protocol_switch"], 1)
        self.assertGreaterEqual(counters["h2_to_http11_failures"], 1)
        self.assertGreaterEqual(counters["error_responses_delivered"], 1)
        self.assertGreaterEqual(counters["half_new_half_old_forwards"], 2)

    def test_legacy_examples_include_cross_tenant_and_protocol_mismatch(self) -> None:
        types = {example["type"] for example in self.report["examples"]}
        self.assertIn("CROSS_TENANT_ADDRESS_POOL_REUSE", types)
        self.assertIn("SESSION_CROSS_TENANT_REUSE", types)
        self.assertIn("DELAYED_CONFIG_PROTOCOL_RESTORE", types)
        self.assertIn("H2_SENT_TO_HTTP11_BACKEND", types)


if __name__ == "__main__":
    unittest.main()

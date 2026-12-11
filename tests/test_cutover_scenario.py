import unittest

from tls_alpn_backend_cutover_validator.acceptance import run_acceptance
from tls_alpn_backend_cutover_validator.scenario import run_incident


class CutoverScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_incident().to_dict()

    def test_canonical_incident_passes_all_invariants(self) -> None:
        self.assertTrue(self.report["passed"], self.report["invariant_errors"])
        evidence = self.report["evidence"]
        self.assertLessEqual(evidence["cutover_convergence_ms"], 3000)
        self.assertGreaterEqual(evidence["rebuilt_after_protocol_failure"], 1)
        self.assertGreaterEqual(evidence["stale_config_rejections"], 2)
        self.assertGreaterEqual(evidence["cross_tenant_session_blocks"], 1)
        self.assertEqual(evidence["pool_identity_audit_violations"], [])
        self.assertEqual(evidence["memory_violations"], [])
        self.assertTrue(evidence["legacy_symptoms_reproduced"])

    def test_tenant_a_moves_from_h2_g1_to_http11_g2(self) -> None:
        a_responses = [
            item for item in self.report["responses"]
            if item.get("tenant_id") == "tenant-a" and item.get("ok")
        ]
        baseline = [item for item in a_responses if item["backend_generation"] == 1]
        cutover = [item for item in a_responses if item["backend_generation"] == 2]
        self.assertTrue(baseline and all(item["backend_protocol"] == "h2" for item in baseline))
        self.assertTrue(cutover and all(item["backend_protocol"] == "http/1.1" for item in cutover))
        rebuilt = [item for item in cutover if item["disposition"] == "REBUILT_SUCCESS"]
        self.assertGreaterEqual(len(rebuilt), 1)

    def test_console_route_remains_on_g1_h2(self) -> None:
        console = [
            item for item in self.report["responses"]
            if item.get("tenant_id") == "tenant-console" and item.get("ok")
        ]
        self.assertGreaterEqual(len(console), 4)
        self.assertTrue(all(item["backend_generation"] == 1 for item in console))
        self.assertTrue(all(item["backend_protocol"] == "h2" for item in console))
        self.assertTrue(all(item["trust_epoch"] == 1 for item in console))

    def test_quick_acceptance_matrix_passes_without_writing(self) -> None:
        report = run_acceptance(quick=True, write=False)
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["checks"]), 14)
        self.assertTrue(all(check["passed"] for check in report["checks"]))


if __name__ == "__main__":
    unittest.main()

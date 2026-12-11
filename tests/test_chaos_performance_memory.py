import unittest

from tls_alpn_backend_cutover_validator.chaos import run_chaos
from tls_alpn_backend_cutover_validator.memory_probe import run_memory_probe
from tls_alpn_backend_cutover_validator.performance import run_benchmark


class ChaosPerformanceMemoryTests(unittest.TestCase):
    def test_quick_chaos_has_zero_violations_and_exercises_cutover(self) -> None:
        report = run_chaos(quick=True)
        self.assertTrue(report["passed_all"], report["episodes"])
        totals = report["totals"]
        self.assertEqual(totals["violations"], 0)
        self.assertGreater(totals["successful"], 0)
        self.assertGreaterEqual(totals["edge_reconnects"], 2)
        self.assertLessEqual(totals["max_cutover_ms"], 3000)
        for episode in report["episodes"]:
            self.assertEqual(episode["pool_violations"], [])
            self.assertEqual(episode["memory_violations"], [])

    def test_benchmark_model_meets_slo(self) -> None:
        result = run_benchmark(quick=True, real_probe=False)
        self.assertTrue(result.passed, result.report)
        self.assertGreaterEqual(result.report["throughput_ratio_worst"], 0.80)
        self.assertLessEqual(result.report["p99_ratio_worst"], 1.10)

    def test_memory_probe_enforces_all_four_classes(self) -> None:
        report = run_memory_probe()
        self.assertTrue(report["passed"], report)
        for name in ("tls_sessions", "connection_pool", "handshake_waiters",
                     "backend_protocol_states"):
            self.assertTrue(report["checks"][name]["passed"], name)


if __name__ == "__main__":
    unittest.main()

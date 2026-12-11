import unittest
from dataclasses import replace

from tls_alpn_backend_cutover_validator.config import MonotonicConfigStore, validate_snapshot
from tls_alpn_backend_cutover_validator.factory import build_world
from tls_alpn_backend_cutover_validator.models import ErrorCode, ProtocolName, normalize_sni, route_pattern_matches


class RoutingConfigTests(unittest.TestCase):
    def test_sni_normalization_and_wildcard(self) -> None:
        self.assertEqual(normalize_sni("  A.Example.TEST. "), "a.example.test")
        self.assertEqual(normalize_sni("A.EXAMPLE.TEST."), "a.example.test")
        self.assertTrue(route_pattern_matches("*.edge.test", "a.edge.test"))
        self.assertTrue(route_pattern_matches("*.edge.test", "x.y.edge.test") is False)
        self.assertFalse(route_pattern_matches("*.edge.test", "edge.test"))
        self.assertTrue(route_pattern_matches("a.edge.test", "A.EDGE.TEST"))

    def test_exact_route_precedence_over_wildcard(self) -> None:
        world = build_world()
        snapshot = world.target
        route = snapshot.route_for_sni("a.edge.test")
        self.assertEqual(route.route_id, "route-a")
        route_c = snapshot.route_for_sni("shared.edge.test")
        self.assertEqual(route_c.route_id, "route-c")

    def test_target_snapshot_is_coherent(self) -> None:
        world = build_world()
        self.assertEqual(validate_snapshot(world.initial), [])
        self.assertEqual(validate_snapshot(world.target), [])
        route_a = world.target.routes["route-a"]
        self.assertEqual(route_a.backend_protocol, ProtocolName.HTTP_1_1)
        self.assertEqual(route_a.http_version, "1.1")
        endpoint = world.target.endpoints[route_a.endpoint_id]
        self.assertIn(ProtocolName.HTTP_1_1, endpoint.supported_protocols)

    def test_incoherent_partial_protocol_update_rejected_by_validator(self) -> None:
        world = build_world()
        partial_route = replace(
            world.target.routes["route-a"],
            backend_protocol=ProtocolName.H2,
            upstream_alpn_offers=(ProtocolName.H2,),
            http_version="2",
        )
        partial = replace(world.target, routes={**world.target.routes, "route-a": partial_route})
        errors = validate_snapshot(partial)
        self.assertTrue(any("does not support h2" in error for error in errors))

    def test_monotonic_store_fences_delayed_revision(self) -> None:
        world = build_world()
        store = MonotonicConfigStore(world.initial)
        accepted = store.publish(world.target, at_ms=100)
        self.assertTrue(accepted.accepted)
        stale = store.publish(world.initial, at_ms=600, source="delayed")
        self.assertFalse(stale.accepted)
        self.assertEqual(stale.error_code, ErrorCode.STALE_CONFIG_REVISION)
        self.assertEqual(store.current.revision, 2)


if __name__ == "__main__":
    unittest.main()

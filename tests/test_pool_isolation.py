import unittest

from tls_alpn_backend_cutover_validator.factory import build_world
from tls_alpn_backend_cutover_validator.models import ErrorCode, HandshakeMode, ProtocolName
from tls_alpn_backend_cutover_validator.pool import PoolProtocolError
from tls_alpn_backend_cutover_validator.proxy import SafeGateway
from tests.test_tls_sessions import hello


class PoolIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.world = build_world()
        self.gateway = SafeGateway(self.world.target, "pool-test")
        a = self.gateway.accept_client_hello(hello(self.world, "tenant-a-g2", at_ms=0))
        c = self.gateway.accept_client_hello(
            hello(self.world, "tenant-c-g2", sni="shared.edge.test", at_ms=0)
        )
        self.assertTrue(a.accepted and c.accepted)
        self.a_edge = a.connection
        self.c_edge = c.connection
        self.a_route = self.gateway.config.current.routes["route-a"]
        self.c_route = self.gateway.config.current.routes["route-c"]
        self.a_identity = self.gateway._identity_for_edge(
            self.a_edge, self.a_route, self.gateway.config.current
        )
        self.c_identity = self.gateway._identity_for_edge(
            self.c_edge, self.c_route, self.gateway.config.current
        )
        self.a_endpoint = self.gateway.config.current.endpoint(self.a_route)

    def test_shared_address_uses_distinct_composite_keys(self) -> None:
        self.assertEqual(self.a_identity.address_only_key(), ("10.20.0.44", 8443))
        self.assertEqual(self.c_identity.address_only_key(), ("10.20.0.44", 8443))
        self.assertNotEqual(self.a_identity.key(), self.c_identity.key())
        self.assertNotEqual(self.a_identity.tenant_id, self.c_identity.tenant_id)

        conn_a, reused_a = self.gateway.pool.acquire(
            self.a_identity, self.a_endpoint, now_ms=1,
            board=self.gateway.board, backend_states=self.gateway.backend_states,
            request_id="req-a",
        )
        conn_c, _ = self.gateway.pool.acquire(
            self.c_identity, self.gateway.config.current.endpoint(self.c_route), now_ms=1,
            board=self.gateway.board, backend_states=self.gateway.backend_states,
            request_id="req-c",
        )
        self.assertFalse(reused_a)
        self.assertNotEqual(conn_a.connection_id, conn_c.connection_id)
        self.assertEqual(conn_a.negotiated_alpn, ProtocolName.HTTP_1_1)
        shared = self.gateway.pool.connections_for_address("10.20.0.44", 8443)
        self.assertEqual(len(shared), 2)
        self.assertEqual(self.gateway.pool.audit_identity_consistency(), [])

        again, reused = self.gateway.pool.acquire(
            self.a_identity, self.a_endpoint, now_ms=2,
            board=self.gateway.board, backend_states=self.gateway.backend_states,
            request_id="req-a-2",
        )
        self.assertTrue(reused)
        self.assertEqual(again.connection_id, conn_a.connection_id)

    def test_drained_connection_rejects_new_stream(self) -> None:
        conn, _ = self.gateway.pool.acquire(
            self.a_identity, self.a_endpoint, now_ms=1,
            board=self.gateway.board, backend_states=self.gateway.backend_states,
            request_id="req-drain",
        )
        self.gateway.pool.begin_stream(conn, 1)
        self.gateway.pool.end_stream(conn)
        drained = self.gateway.pool.drain_routes({"route-a"})
        self.assertEqual(drained, 1)
        with self.assertRaises(PoolProtocolError) as context:
            self.gateway.pool.begin_stream(conn, 2)
        self.assertEqual(context.exception.code, ErrorCode.OLD_CONNECTION_NEW_STREAM)

    def test_protocol_fault_is_discarded_and_rebuilt(self) -> None:
        self.gateway.inject_handshake_fault(
            self.a_identity.key(), times=1, code=ErrorCode.BACKEND_ALPN_MISMATCH
        )
        with self.assertRaises(PoolProtocolError) as context:
            self.gateway.pool.acquire(
                self.a_identity, self.a_endpoint, now_ms=1,
                board=self.gateway.board, backend_states=self.gateway.backend_states,
                request_id="req-fault",
                fault_plans=self.gateway.fault_plans,
            )
        self.assertEqual(context.exception.code, ErrorCode.BACKEND_ALPN_MISMATCH)
        conn, _ = self.gateway.pool.acquire(
            self.a_identity, self.a_endpoint, now_ms=2,
            board=self.gateway.board, backend_states=self.gateway.backend_states,
            request_id="req-rebuild",
            fault_plans=self.gateway.fault_plans,
        )
        self.assertEqual(conn.negotiated_alpn, ProtocolName.HTTP_1_1)
        self.assertEqual(self.gateway.pool.protocol_failures, 1)


if __name__ == "__main__":
    unittest.main()

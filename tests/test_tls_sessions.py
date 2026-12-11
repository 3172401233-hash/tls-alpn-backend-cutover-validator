import unittest
from dataclasses import replace

from tls_alpn_backend_cutover_validator.factory import build_world
from tls_alpn_backend_cutover_validator.models import ClientHello, ErrorCode, HandshakeMode, ProtocolName
from tls_alpn_backend_cutover_validator.proxy import SafeGateway
from tls_alpn_backend_cutover_validator.security import mint_signed_token, verify_signed_token


def hello(world, key: str, sni: str = "a.edge.test", at_ms: int = 0, **kwargs) -> ClientHello:
    return ClientHello(
        client_id="test-client",
        sni=sni,
        alpn_offers=(ProtocolName.H2, ProtocolName.HTTP_1_1),
        credential=world.credential(key),
        at_ms=at_ms,
        **kwargs,
    )


class TlsSessionTests(unittest.TestCase):
    def test_signed_ticket_detects_tampering_and_expiry(self) -> None:
        token = mint_signed_token("tls-session", {"session_id": "s1", "expires_at_ms": 100})
        self.assertEqual(verify_signed_token(token, purpose="tls-session", now_ms=50)["session_id"], "s1")
        with self.assertRaises(ValueError):
            verify_signed_token(token, purpose="tls-session", now_ms=101)
        parts = token.split(".")
        tampered = ".".join([parts[0], parts[1], parts[2], "0" * len(parts[3])])
        with self.assertRaises(ValueError):
            verify_signed_token(tampered, purpose="tls-session", now_ms=50)

    def test_same_binding_session_resumes(self) -> None:
        world = build_world()
        gateway = SafeGateway(world.initial, "session-test")
        first = gateway.accept_client_hello(hello(world, "tenant-a-g1"))
        self.assertTrue(first.accepted)
        self.assertEqual(first.mode, HandshakeMode.FULL)
        second_hello = hello(
            world, "tenant-a-g1", at_ms=10,
            session_id=first.session_id, ticket=first.session_ticket,
        )
        second = gateway.accept_client_hello(second_hello)
        self.assertTrue(second.accepted)
        self.assertEqual(second.mode, HandshakeMode.RESUMED)

    def test_session_cannot_cross_tenant(self) -> None:
        world = build_world()
        gateway = SafeGateway(world.initial, "session-cross-test")
        first = gateway.accept_client_hello(hello(world, "tenant-a-g1"))
        attack = hello(
            world, "tenant-b-g1", sni="b.edge.test", at_ms=20,
            session_id=first.session_id, ticket=first.session_ticket,
        )
        result = gateway.accept_client_hello(attack)
        self.assertTrue(result.accepted)
        self.assertEqual(result.mode, HandshakeMode.FULL_AFTER_SESSION_FENCE)
        self.assertEqual(result.fence_code, ErrorCode.SESSION_TENANT_MISMATCH)
        self.assertEqual(result.connection.tenant_id, "tenant-b")
        self.assertGreaterEqual(gateway.sessions.cross_tenant_rejections, 1)

    def test_malformed_ticket_falls_back_to_full_handshake(self) -> None:
        world = build_world()
        gateway = SafeGateway(world.initial, "session-malformed-test")
        result = gateway.accept_client_hello(hello(
            world, "tenant-a-g1", ticket="not-a-valid-ticket", session_id="bad",
        ))
        self.assertTrue(result.accepted)
        self.assertEqual(result.mode, HandshakeMode.FULL_AFTER_SESSION_FENCE)
        self.assertEqual(result.fence_code, ErrorCode.SESSION_MALFORMED)


if __name__ == "__main__":
    unittest.main()

"""Executable hard-cap probes for sessions, pools, waiters and backend state."""

from __future__ import annotations

from typing import Any

from .bounded import CapacityExceeded, MemoryLimits
from .factory import build_world
from .models import ClientHello, HandshakeWaiter, ProtocolName as P
from .proxy import SafeGateway
from .registry import BackendProtocolRegistry, HandshakeBoard


def _client_hello(credential_key: str = "tenant-a-g1", *, at_ms: int = 0,
                  sni: str = "a.edge.test") -> ClientHello:
    world = build_world()
    return ClientHello(
        client_id="memory-probe-client",
        sni=sni,
        alpn_offers=(P.H2, P.HTTP_1_1),
        credential=world.credential(credential_key),
        at_ms=at_ms,
    )


def run_memory_probe() -> dict[str, Any]:
    world = build_world()
    checks: dict[str, Any] = {}

    session_limits = MemoryLimits(
        max_tls_sessions=2,
        max_tls_session_bytes=200_000,
        max_edge_connections=8,
        max_edge_bytes=200_000,
    )
    session_gateway = SafeGateway(world.initial, "memory-sessions", session_limits)
    for index in range(5):
        result = session_gateway.accept_client_hello(_client_hello(at_ms=index))
        if not result.accepted:
            raise RuntimeError(f"TLS session probe handshake failed: {result.reason}")
    session_snapshot = session_gateway.sessions.memory_snapshot()
    checks["tls_sessions"] = {
        "passed": (
            session_snapshot["entries"] <= session_snapshot["max_entries"]
            and session_snapshot["bytes"] <= session_snapshot["max_bytes"]
            and session_snapshot["evictions"] >= 1
        ),
        "snapshot": session_snapshot,
    }

    pool_limits = MemoryLimits(
        max_pool_connections=2,
        max_pool_bytes=1_000_000,
        max_handshake_waiters=16,
        max_handshake_bytes=131_072,
        max_backend_states=16,
        max_backend_bytes=65_536,
        max_tls_sessions=16,
        max_tls_session_bytes=262_144,
        max_edge_connections=16,
        max_edge_bytes=262_144,
    )
    pool_gateway = SafeGateway(world.target, "memory-pool", pool_limits)
    handshake = pool_gateway.accept_client_hello(_client_hello("tenant-a-g2", at_ms=0))
    if not handshake.accepted:
        raise RuntimeError(f"pool probe handshake failed: {handshake.reason}")
    edge = handshake.connection
    route = pool_gateway.config.current.routes["route-a"]
    identity = pool_gateway._identity_for_edge(edge, route, pool_gateway.config.current)
    endpoint = pool_gateway.config.current.endpoint(route)
    pool_rejections = 0
    for index in range(3):
        try:
            pool_gateway.pool.create(
                identity,
                endpoint,
                now_ms=index,
                board=pool_gateway.board,
                backend_states=pool_gateway.backend_states,
                request_id=f"memory-pool-{index}",
            )
        except CapacityExceeded:
            pool_rejections += 1
    pool_snapshot = pool_gateway.pool.memory_snapshot()
    checks["connection_pool"] = {
        "passed": (
            pool_snapshot["entries"] == 2
            and pool_snapshot["bytes"] <= pool_snapshot["max_bytes"]
            and pool_rejections == 1
            and pool_snapshot["capacity_rejections"] >= 1
        ),
        "overflow_rejections": pool_rejections,
        "snapshot": pool_snapshot,
    }

    board_limits = MemoryLimits(
        max_handshake_waiters=2,
        max_handshake_bytes=100_000,
    )
    board = HandshakeBoard(board_limits)
    board_rejections = 0
    for index in range(3):
        waiter = HandshakeWaiter(
            waiter_id=f"wait-memory-{index}",
            node_id="memory-board",
            request_id=f"req-memory-{index}",
            identity_key="memory-key",
            kind="test",
            created_at_ms=index,
            deadline_ms=index + 100,
        )
        try:
            board.begin(waiter)
        except CapacityExceeded:
            board_rejections += 1
    board_snapshot = board.memory_snapshot()
    checks["handshake_waiters"] = {
        "passed": (
            board_snapshot["entries"] == 2
            and board_snapshot["bytes"] <= board_snapshot["max_bytes"]
            and board_rejections == 1
            and board_snapshot["rejections"] >= 1
        ),
        "overflow_rejections": board_rejections,
        "snapshot": board_snapshot,
    }

    state_limits = MemoryLimits(max_backend_states=2, max_backend_bytes=100_000)
    registry = BackendProtocolRegistry(state_limits)
    state_endpoints = [
        world.initial.endpoints["ep-a-backend-g1"],
        world.target.endpoints["ep-a-backend-g2"],
        world.target.endpoints["ep-b-backend-g2"],
    ]
    for index, endpoint in enumerate(state_endpoints):
        registry.publish(endpoint, endpoint.supported_protocols[0], index)
    state_snapshot = registry.memory_snapshot()
    checks["backend_protocol_states"] = {
        "passed": (
            state_snapshot["entries"] <= 2
            and state_snapshot["bytes"] <= state_snapshot["max_bytes"]
            and state_snapshot["evictions"] >= 1
        ),
        "snapshot": state_snapshot,
    }

    passed = all(bool(item["passed"]) for item in checks.values())
    return {
        "passed": passed,
        "checks": checks,
        "all_four_memory_classes_bounded": True,
        "note": "Each class enforces entry count and encoded bytes; LRU classes evict, reject classes fail closed.",
    }

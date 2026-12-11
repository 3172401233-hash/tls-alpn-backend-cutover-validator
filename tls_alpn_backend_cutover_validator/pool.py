"""Composite identity connection pool and explicit protocol rebuilds."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .bounded import BoundedMap, CapacityExceeded, MemoryLimits
from .ids import IdFactory
from .models import (
    BackendEndpoint,
    ConnectionState,
    ErrorCode,
    HandshakeWaiter,
    PoolConnection,
    PoolIdentity,
    ProtocolName,
)
from .registry import BackendProtocolRegistry, HandshakeBoard


class PoolProtocolError(RuntimeError):
    def __init__(self, code: ErrorCode, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass
class FaultPlan:
    remaining: int
    code: ErrorCode
    mode: str = "failure"


class ConnectionPool:
    """Pool keyed by the complete immutable connection identity.

    The old address-only pool is represented by :class:`legacy.LegacyPool`.
    This pool never returns a connection whose tenant, SNI, certificate, trust
    generation, route revision, endpoint generation or ALPN differs.
    """

    def __init__(self, limits: MemoryLimits, *, id_factory: Optional[IdFactory] = None) -> None:
        self.limits = limits
        self.ids = id_factory or IdFactory("pool")
        self.connections = BoundedMap[str, PoolConnection](
            "pool-connections",
            limits.max_pool_connections,
            limits.max_pool_bytes,
            eviction="reject",
            size_fn=PoolConnection.size_bytes,
        )
        self.created = 0
        self.reused = 0
        self.closed = 0
        self.drained = 0
        self.protocol_failures = 0
        self.capacity_rejections = 0

    def find_ready(self, identity: PoolIdentity) -> Optional[PoolConnection]:
        for connection in self.connections.values():
            if connection.identity.key() != identity.key():
                continue
            if connection.can_accept_stream():
                return connection
        return None

    def begin_stream(self, connection: PoolConnection, now_ms: int) -> None:
        if connection.state is ConnectionState.DRAINING:
            raise PoolProtocolError(
                ErrorCode.OLD_CONNECTION_NEW_STREAM,
                f"connection {connection.connection_id} is draining and cannot take new streams",
            )
        if connection.state in (ConnectionState.CLOSED, ConnectionState.FAILED):
            raise PoolProtocolError(
                ErrorCode.OLD_CONNECTION_NEW_STREAM,
                f"connection {connection.connection_id} is {connection.state.value} and cannot take new streams",
            )
        if connection.state is not ConnectionState.READY:
            raise PoolProtocolError(
                ErrorCode.POOL_IDENTITY_MISMATCH,
                f"connection {connection.connection_id} is {connection.state.value}",
            )
        if connection.active_streams >= connection.max_streams:
            raise PoolProtocolError(
                ErrorCode.CAPACITY_EXCEEDED,
                f"connection {connection.connection_id} has reached max streams",
            )
        connection.active_streams += 1
        connection.total_streams += 1
        connection.last_used_ms = now_ms

    def end_stream(self, connection: PoolConnection) -> None:
        connection.active_streams = max(0, connection.active_streams - 1)

    def _consume_fault(self, identity: PoolIdentity,
                       fault_plans: Optional[dict[str, FaultPlan]]) -> Optional[FaultPlan]:
        if not fault_plans:
            return None
        plan = fault_plans.get(identity.key())
        if plan is None or plan.remaining <= 0:
            return None
        plan.remaining -= 1
        return plan

    def create(
        self,
        identity: PoolIdentity,
        endpoint: BackendEndpoint,
        *,
        now_ms: int,
        board: HandshakeBoard,
        backend_states: BackendProtocolRegistry,
        request_id: str,
        fault_plans: Optional[dict[str, FaultPlan]] = None,
    ) -> PoolConnection:
        waiter_id = f"wait-{self.ids.next()}"
        waiter = HandshakeWaiter(
            waiter_id=waiter_id,
            node_id=identity.node_id,
            request_id=request_id,
            identity_key=identity.key(),
            kind="backend-tls-alpn",
            created_at_ms=now_ms,
            deadline_ms=now_ms + 5_000,
        )
        try:
            board.begin(waiter)
        except CapacityExceeded:
            self.capacity_rejections += 1
            raise

        try:
            fault = self._consume_fault(identity, fault_plans)
            if fault is not None:
                self.protocol_failures += 1
                board.resolve(waiter_id, error_code=fault.code, now_ms=now_ms)
                raise PoolProtocolError(
                    fault.code,
                    f"injected backend handshake fault for {identity.route_id}: {fault.code.value}",
                )

            selected = endpoint.negotiate_alpn((identity.upstream_alpn,))
            if selected is None:
                self.protocol_failures += 1
                board.resolve(waiter_id, error_code=ErrorCode.BACKEND_ALPN_MISMATCH, now_ms=now_ms)
                raise PoolProtocolError(
                    ErrorCode.BACKEND_ALPN_MISMATCH,
                    f"endpoint {endpoint.endpoint_id} supports "
                    f"{[p.value for p in endpoint.supported_protocols]} but required "
                    f"{identity.upstream_alpn.value}",
                )

            if selected != identity.backend_protocol or selected != identity.upstream_alpn:
                self.protocol_failures += 1
                board.resolve(
                    waiter_id,
                    error_code=ErrorCode.BACKEND_PROTOCOL_GENERATION_MISMATCH,
                    now_ms=now_ms,
                )
                raise PoolProtocolError(
                    ErrorCode.BACKEND_PROTOCOL_GENERATION_MISMATCH,
                    f"negotiated {selected.value} but binding requires "
                    f"{identity.backend_protocol.value}",
                )

            if endpoint.certificate.fingerprint != identity.backend_cert_fingerprint:
                self.protocol_failures += 1
                board.resolve(waiter_id, error_code=ErrorCode.BACKEND_CERTIFICATE_MISMATCH, now_ms=now_ms)
                raise PoolProtocolError(
                    ErrorCode.BACKEND_CERTIFICATE_MISMATCH,
                    "backend certificate fingerprint changed before the immutable pool binding was created",
                )
            if not endpoint.certificate.matches_sni(endpoint.upstream_sni):
                self.protocol_failures += 1
                board.resolve(waiter_id, error_code=ErrorCode.BACKEND_CERTIFICATE_MISMATCH, now_ms=now_ms)
                raise PoolProtocolError(
                    ErrorCode.BACKEND_CERTIFICATE_MISMATCH,
                    f"backend certificate does not cover upstream SNI {endpoint.upstream_sni}",
                )

            connection_id = self.ids.next()
            connection = PoolConnection(
                connection_id=connection_id,
                identity=identity,
                state=ConnectionState.READY,
                negotiated_alpn=selected,
                observed_backend_cert_fingerprint=endpoint.certificate.fingerprint,
                created_at_ms=now_ms,
                negotiated_at_ms=now_ms + 1,
                last_used_ms=now_ms,
            )
            try:
                self.connections.set(connection_id, connection, connection.size_bytes())
            except CapacityExceeded:
                self.capacity_rejections += 1
                board.resolve(waiter_id, error_code=ErrorCode.CAPACITY_EXCEEDED, now_ms=now_ms)
                raise

            backend_states.publish(endpoint, selected, now_ms + 1)
            board.resolve(waiter_id, now_ms=now_ms + 1)
            self.created += 1
            return connection
        finally:
            board.remove(waiter_id)

    def acquire(
        self,
        identity: PoolIdentity,
        endpoint: BackendEndpoint,
        *,
        now_ms: int,
        board: HandshakeBoard,
        backend_states: BackendProtocolRegistry,
        request_id: str,
        fault_plans: Optional[dict[str, FaultPlan]] = None,
    ) -> tuple[PoolConnection, bool]:
        existing = self.find_ready(identity)
        if existing is not None:
            existing.last_used_ms = now_ms
            self.reused += 1
            return existing, True
        connection = self.create(
            identity,
            endpoint,
            now_ms=now_ms,
            board=board,
            backend_states=backend_states,
            request_id=request_id,
            fault_plans=fault_plans,
        )
        return connection, False

    def discard(self, connection: PoolConnection, reason: str, *, now_ms: int = 0) -> None:
        connection.state = ConnectionState.FAILED
        connection.close_reason = reason
        self.connections.pop(connection.connection_id)
        self.closed += 1

    def drain_routes(self, route_ids: set[str], reason: str = "route generation cutover") -> int:
        count = 0
        for connection in self.connections.values():
            if connection.identity.route_id not in route_ids:
                continue
            if connection.state is ConnectionState.READY:
                connection.state = ConnectionState.DRAINING
                connection.close_reason = reason
                self.drained += 1
                count += 1
                if connection.active_streams == 0:
                    connection.state = ConnectionState.CLOSED
                    self.connections.pop(connection.connection_id)
                    self.closed += 1
        return count

    def close_drained(self, *, now_ms: int = 0) -> int:
        count = 0
        for connection in list(self.connections.values()):
            if connection.state is ConnectionState.DRAINING and connection.active_streams == 0:
                connection.state = ConnectionState.CLOSED
                connection.close_reason = connection.close_reason or "drain complete"
                self.connections.pop(connection.connection_id)
                self.closed += 1
                count += 1
        return count

    def connections_for_address(self, host: str, port: int) -> list[PoolConnection]:
        return [
            connection for connection in self.connections.values()
            if connection.identity.address_only_key() == (host.lower(), port)
        ]

    def audit_identity_consistency(self) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []
        for connection in self.connections.values():
            identity = connection.identity
            if connection.negotiated_alpn != identity.backend_protocol:
                violations.append({
                    "connection_id": connection.connection_id,
                    "code": ErrorCode.BACKEND_PROTOCOL_GENERATION_MISMATCH.value,
                    "detail": "negotiated ALPN differs from identity",
                })
            if connection.observed_backend_cert_fingerprint != identity.backend_cert_fingerprint:
                violations.append({
                    "connection_id": connection.connection_id,
                    "code": ErrorCode.BACKEND_CERTIFICATE_MISMATCH.value,
                    "detail": "backend certificate fingerprint differs from identity",
                })
        return violations

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "name": "connection_pool",
            **self.connections.watermark_dict(),
            "created": self.created,
            "reused": self.reused,
            "closed": self.closed,
            "drained": self.drained,
            "protocol_failures": self.protocol_failures,
            "capacity_rejections": self.capacity_rejections,
        }

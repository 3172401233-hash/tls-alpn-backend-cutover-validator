"""Safe edge gateway and deterministic fleet wiring."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Optional

from .bounded import BoundedMap, BoundedRing, CapacityExceeded, MemoryLimits
from .config import ConfigEvent, MonotonicConfigStore
from .ids import IdFactory
from .models import (
    ClientHello,
    ConnectionState,
    Disposition,
    EdgeConnection,
    ErrorCode,
    HandshakeMode,
    HandshakeResult,
    PoolIdentity,
    Request,
    Response,
    RouteSnapshot,
    normalize_sni,
)
from .pool import ConnectionPool, FaultPlan, PoolProtocolError
from .registry import BackendProtocolRegistry, HandshakeBoard
from .session import TlsSessionStore


class SafeGateway:
    """One deterministic ingress proxy process.

    The gateway never mutates a negotiated binding.  A configuration cutover
    publishes one complete snapshot, fences old sessions, drains old pooled
    connections and marks old edge connections as draining.  Protocol errors
    discard the bad pool connection and create a fresh exact-key connection.
    """

    def __init__(self, snapshot: RouteSnapshot, node_id: str,
                 limits: Optional[MemoryLimits] = None) -> None:
        self.node_id = node_id
        self.limits = limits or MemoryLimits()
        self.config = MonotonicConfigStore(snapshot)
        self.sessions = TlsSessionStore(self.limits)
        self.pool = ConnectionPool(self.limits, id_factory=IdFactory(f"up-{node_id}"))
        self.board = HandshakeBoard(self.limits)
        self.backend_states = BackendProtocolRegistry(self.limits)
        self.edges = BoundedMap[str, EdgeConnection](
            "edge-connections",
            self.limits.max_edge_connections,
            self.limits.max_edge_bytes,
            eviction="lru",
            size_fn=EdgeConnection.size_bytes,
        )
        self.edge_ids = IdFactory(f"edge-{node_id}")
        self.request_ids = IdFactory(f"req-{node_id}")
        self.events = BoundedRing[dict[str, Any]](self.limits.max_event_records)
        self.fault_plans: dict[str, FaultPlan] = {}
        self.metrics: dict[str, int] = defaultdict(int)
        self.edge_incarnations = 0

    def record(self, at_ms: int, kind: str, **details: Any) -> dict[str, Any]:
        event = {"at_ms": at_ms, "node_id": self.node_id, "kind": kind, **details}
        self.events.append(event)
        return event

    def inject_handshake_fault(self, identity_key: str, *, times: int = 1,
                               code: ErrorCode = ErrorCode.BACKEND_ALPN_MISMATCH) -> None:
        self.fault_plans[identity_key] = FaultPlan(remaining=times, code=code)

    def _reject_handshake(self, hello: ClientHello, code: ErrorCode, reason: str,
                          *, mode: HandshakeMode = HandshakeMode.REJECTED,
                          fence_code: Optional[ErrorCode] = None) -> HandshakeResult:
        self.metrics["handshake_rejected"] += 1
        self.record(hello.at_ms, "client_handshake_rejected", client_id=hello.client_id,
                    sni=hello.sni, error_code=code.value, reason=reason,
                    fence_code=fence_code.value if fence_code else None)
        return HandshakeResult(
            accepted=False,
            mode=mode,
            error_code=code,
            reason=reason,
            fence_code=fence_code,
        )

    def accept_client_hello(self, hello: ClientHello) -> HandshakeResult:
        now_ms = hello.at_ms
        snapshot = self.config.current
        route = snapshot.route_for_sni(hello.sni)
        if route is None:
            return self._reject_handshake(
                hello, ErrorCode.ROUTE_NOT_FOUND, f"no active SNI route for {hello.sni}"
            )

        certificate = snapshot.certificate(route)
        if not certificate.matches_sni(hello.sni) or not certificate.valid_at(now_ms):
            return self._reject_handshake(
                hello,
                ErrorCode.SNI_CERTIFICATE_MISMATCH,
                f"certificate {certificate.cert_id} does not cover or is not valid at {hello.sni}",
            )

        selected_alpn = next(
            (protocol for protocol in route.frontend_protocols if protocol in hello.alpn_offers),
            None,
        )
        if selected_alpn is None:
            return self._reject_handshake(
                hello,
                ErrorCode.ALPN_NO_COMMON_PROTOCOL,
                f"client offers {[p.value for p in hello.alpn_offers]}; "
                f"route offers {[p.value for p in route.frontend_protocols]}",
            )

        if (hello.credential.tenant_id != route.tenant_id
                or hello.credential.principal not in route.allowed_principals):
            return self._reject_handshake(
                hello,
                ErrorCode.TENANT_ROUTE_MISMATCH,
                f"credential {hello.credential.tenant_id}/{hello.credential.principal} "
                f"is not authorized for route {route.route_id}",
            )

        trust = snapshot.trust(route)
        if not trust.accepts(hello.credential, now_ms):
            code = (
                ErrorCode.CLIENT_TRUST_GENERATION_MISMATCH
                if hello.credential.trust_epoch != route.trust_epoch
                else ErrorCode.PRINCIPAL_NOT_TRUSTED
            )
            return self._reject_handshake(
                hello,
                code,
                f"client credential trust epoch {hello.credential.trust_epoch} is not accepted by "
                f"listener trust epoch {route.trust_epoch}",
            )

        resume_decision = None
        if hello.session_id or hello.ticket:
            resume_decision = self.sessions.try_resume(
                hello, route, snapshot, selected_alpn, now_ms
            )

        mode = HandshakeMode.FULL
        fence_code: Optional[ErrorCode] = None
        session_ticket: Optional[str] = None
        session_id: str
        binding_fingerprint: str

        if resume_decision is not None and resume_decision.resumed and resume_decision.record:
            mode = HandshakeMode.RESUMED
            record = resume_decision.record
            session_id = record.session_id
            binding_fingerprint = record.binding_fingerprint
            self.metrics["handshakes_resumed"] += 1
        else:
            if resume_decision is not None:
                fence_code = resume_decision.code
                mode = HandshakeMode.FULL_AFTER_SESSION_FENCE
                self.metrics["sessions_fenced"] += 1
                self.record(
                    now_ms,
                    "tls_session_fenced",
                    client_id=hello.client_id,
                    sni=hello.sni,
                    session_id=hello.session_id,
                    code=fence_code.value if fence_code else None,
                    reason=resume_decision.reason,
                )
            session_id = f"sess-{self.edge_ids.next()}"
            binding_fingerprint = snapshot.binding_fingerprint(
                route, selected_alpn, hello.credential.principal
            )
            _, session_ticket = self.sessions.issue(
                session_id=session_id,
                hello=hello,
                route=route,
                snapshot=snapshot,
                selected_alpn=selected_alpn,
                now_ms=now_ms,
                binding_fingerprint=binding_fingerprint,
            )
            self.metrics["handshakes_full"] += 1

        self.edge_incarnations += 1
        edge_id = self.edge_ids.next()
        edge = EdgeConnection(
            connection_id=edge_id,
            node_id=self.node_id,
            incarnation=self.edge_incarnations,
            tenant_id=route.tenant_id,
            principal=hello.credential.principal,
            sni=hello.sni,
            front_protocol=selected_alpn,
            certificate_id=certificate.cert_id,
            cert_fingerprint=certificate.fingerprint,
            trust_epoch=route.trust_epoch,
            config_revision=route.config_revision,
            route_id=route.route_id,
            route_version=route.route_version,
            binding_fingerprint=binding_fingerprint,
            session_id=session_id,
            state=ConnectionState.READY,
            created_at_ms=now_ms,
            last_used_ms=now_ms,
        )
        try:
            self.edges.set(edge_id, edge, edge.size_bytes())
        except CapacityExceeded:
            return self._reject_handshake(
                hello, ErrorCode.CAPACITY_EXCEEDED, "edge connection memory limit reached"
            )

        self.metrics["handshakes_accepted"] += 1
        self.record(
            now_ms,
            "client_handshake_accepted",
            client_id=hello.client_id,
            edge_connection_id=edge_id,
            mode=mode.value,
            sni=hello.sni,
            tenant_id=edge.tenant_id,
            principal=edge.principal,
            selected_alpn=selected_alpn.value,
            certificate_id=edge.certificate_id,
            cert_fingerprint=edge.cert_fingerprint,
            trust_epoch=edge.trust_epoch,
            route_id=edge.route_id,
            route_version=edge.route_version,
            binding_fingerprint=edge.binding_fingerprint,
            session_id=session_id,
            fence_code=fence_code.value if fence_code else None,
        )
        return HandshakeResult(
            accepted=True,
            mode=mode,
            connection=edge,
            selected_alpn=selected_alpn,
            session_id=session_id,
            session_ticket=session_ticket,
            fence_code=fence_code,
        )

    def receive_config(self, snapshot: RouteSnapshot, *, at_ms: int,
                       source: str = "delayed-controller",
                       event_id: Optional[str] = None) -> ConfigEvent:
        event = self.config.publish(snapshot, source=source, event_id=event_id, at_ms=at_ms)
        self.record(
            at_ms,
            "config_received",
            source=source,
            revision=snapshot.revision,
            accepted=event.accepted,
            error_code=event.error_code.value if event.error_code else None,
            detail=event.detail,
        )
        return event

    def cutover(self, target: RouteSnapshot, *, at_ms: int,
                affected_route_ids: set[str],
                old_snapshot: Optional[RouteSnapshot] = None,
                source: str = "cutover-coordinator",
                event_id: Optional[str] = None) -> ConfigEvent:
        event = self.config.publish(
            target, source=source, event_id=event_id or f"cutover-{target.revision}", at_ms=at_ms
        )
        if not event.accepted:
            self.record(at_ms, "cutover_rejected", revision=target.revision, detail=event.detail)
            return event

        fenced_sessions = self.sessions.revoke_route_generations(
            affected_route_ids,
            reason=f"cutover snapshot revision {target.revision}",
        )
        drained_pools = self.pool.drain_routes(
            affected_route_ids, reason=f"cutover revision {target.revision}"
        )
        drained_edges = 0
        for edge in self.edges.values():
            if edge.route_id in affected_route_ids and edge.state is ConnectionState.READY:
                edge.state = ConnectionState.DRAINING
                edge.close_reason = f"cutover revision {target.revision}"
                drained_edges += 1

        superseded_backends = 0
        if old_snapshot is not None:
            for route_id in affected_route_ids:
                old_route = old_snapshot.routes.get(route_id)
                if old_route is not None:
                    superseded_backends += self.backend_states.supersede_endpoint(
                        old_route.endpoint_id
                    )

        self.metrics["cutovers_applied"] += 1
        self.record(
            at_ms,
            "cutover_applied",
            revision=target.revision,
            affected_routes=sorted(affected_route_ids),
            fenced_sessions=fenced_sessions,
            drained_pool_connections=drained_pools,
            drained_edge_connections=drained_edges,
            superseded_backend_states=superseded_backends,
        )
        return event

    def close_drained_connections(self, now_ms: int) -> int:
        pool_closed = self.pool.close_drained(now_ms=now_ms)
        edge_closed = 0
        for edge in self.edges.values():
            if edge.state is ConnectionState.DRAINING and edge.active_streams == 0:
                edge.state = ConnectionState.CLOSED
                edge_closed += 1
        return pool_closed + edge_closed

    def _identity_for_edge(self, edge: EdgeConnection, route, snapshot: RouteSnapshot) -> PoolIdentity:
        certificate = snapshot.certificate(route)
        trust = snapshot.trust(route)
        endpoint = snapshot.endpoint(route)
        return PoolIdentity(
            node_id=self.node_id,
            tenant_id=edge.tenant_id,
            principal=edge.principal,
            sni=edge.sni,
            route_id=edge.route_id,
            route_version=edge.route_version,
            config_revision=edge.config_revision,
            certificate_id=edge.certificate_id,
            cert_fingerprint=edge.cert_fingerprint,
            trust_epoch=edge.trust_epoch,
            front_protocol=edge.front_protocol,
            backend_cluster_id=route.backend_cluster_id,
            endpoint_id=endpoint.endpoint_id,
            host=endpoint.host,
            port=endpoint.port,
            upstream_sni=endpoint.upstream_sni,
            backend_generation=endpoint.generation,
            backend_protocol=route.backend_protocol,
            upstream_alpn=route.backend_protocol,
            backend_certificate_id=endpoint.certificate.cert_id,
            backend_cert_fingerprint=endpoint.certificate.fingerprint,
        )

    def _failure_response(self, request: Request, code: ErrorCode, reason: str,
                          status_code: int = 502, disposition: Disposition = Disposition.FAILED,
                          edge: Optional[EdgeConnection] = None,
                          rebuild_count: int = 0,
                          attempt: int = 1) -> Response:
        return Response(
            request_id=request.request_id,
            ok=False,
            status_code=status_code,
            disposition=disposition,
            node_id=self.node_id,
            tenant_id=(edge.tenant_id if edge else request.tenant_id),
            principal=(edge.principal if edge else request.principal),
            sni=(edge.sni if edge else request.sni),
            edge_connection_id=request.edge_connection_id,
            pool_connection_id=None,
            route_id=(edge.route_id if edge else None),
            route_version=(edge.route_version if edge else None),
            config_revision=(edge.config_revision if edge else None),
            front_protocol=(edge.front_protocol if edge else request.front_protocol),
            backend_protocol=None,
            backend_generation=None,
            certificate_fingerprint=(edge.cert_fingerprint if edge else None),
            trust_epoch=(edge.trust_epoch if edge else None),
            binding_fingerprint=(edge.binding_fingerprint if edge else None),
            attempt=attempt,
            rebuild_count=rebuild_count,
            error_code=code,
            reason=reason,
        )

    def _backend_exchange(self, connection, route, endpoint, request: Request, attempt: int) -> dict[str, Any]:
        if connection.negotiated_alpn != route.backend_protocol:
            raise PoolProtocolError(
                ErrorCode.BACKEND_PROTOCOL_GENERATION_MISMATCH,
                "pool connection protocol does not match immutable route protocol",
            )
        return {
            "status": 200,
            "endpoint_id": endpoint.endpoint_id,
            "cluster_id": endpoint.cluster_id,
            "backend_generation": endpoint.generation,
            "host": endpoint.host,
            "port": endpoint.port,
            "upstream_sni": endpoint.upstream_sni,
            "backend_alpn": connection.negotiated_alpn.value,
            "http_version": route.http_version,
            "tenant_id": connection.identity.tenant_id,
            "principal": connection.identity.principal,
            "sni": connection.identity.sni,
            "certificate_fingerprint": endpoint.certificate.fingerprint,
            "connection_id": connection.connection_id,
            "stream_id": request.stream_id,
            "request_nonce": request.payload_nonce,
            "attempt": attempt,
        }

    def handle_request(self, request: Request) -> Response:
        self.metrics["requests_total"] += 1
        edge = self.edges.get(request.edge_connection_id) if request.edge_connection_id else None
        if edge is None:
            self.metrics["requests_missing_edge"] += 1
            return self._failure_response(
                request, ErrorCode.ROUTE_NOT_FOUND, "unknown or expired edge connection",
                status_code=400, disposition=Disposition.REJECTED,
            )

        if edge.state is not ConnectionState.READY:
            self.metrics["requests_on_draining_edge"] += 1
            return self._failure_response(
                request, ErrorCode.EDGE_DRAINING,
                f"edge connection {edge.connection_id} is {edge.state.value}; client must reconnect",
                status_code=503, disposition=Disposition.REJECTED, edge=edge,
            )

        snapshot = self.config.current
        route = snapshot.routes.get(edge.route_id)
        if route is None or not route.active:
            return self._failure_response(
                request, ErrorCode.ROUTE_NOT_FOUND, f"route {edge.route_id} is absent",
                status_code=503, disposition=Disposition.REJECTED, edge=edge,
            )

        expected_binding = snapshot.binding_fingerprint(route, edge.front_protocol, edge.principal)
        if expected_binding != edge.binding_fingerprint:
            self.metrics["binding_mismatches"] += 1
            return self._failure_response(
                request, ErrorCode.POOL_IDENTITY_MISMATCH,
                "edge binding does not match current coherent snapshot",
                status_code=503, disposition=Disposition.REJECTED, edge=edge,
            )
        if (request.tenant_id != edge.tenant_id or request.principal != edge.principal
                or normalize_sni(request.sni) != normalize_sni(edge.sni)):
            self.metrics["tenant_mismatches"] += 1
            return self._failure_response(
                request, ErrorCode.TENANT_ROUTE_MISMATCH,
                "request identity/SNI does not match the authenticated edge connection",
                status_code=403, disposition=Disposition.REJECTED, edge=edge,
            )

        identity = self._identity_for_edge(edge, route, snapshot)
        endpoint = snapshot.endpoint(route)
        rebuild_count = 0
        last_error: Optional[PoolProtocolError] = None
        bad_connection = None

        for attempt in range(1, 3):
            bad_connection = None
            try:
                connection, reused = self.pool.acquire(
                    identity,
                    endpoint,
                    now_ms=request.at_ms,
                    board=self.board,
                    backend_states=self.backend_states,
                    request_id=request.request_id,
                    fault_plans=self.fault_plans,
                )
                bad_connection = connection
                self.pool.begin_stream(connection, request.at_ms)
                edge.active_streams += 1
                edge.last_used_ms = request.at_ms
                try:
                    echo = self._backend_exchange(connection, route, endpoint, request, attempt)
                finally:
                    self.pool.end_stream(connection)
                    edge.active_streams = max(0, edge.active_streams - 1)

                self.metrics["requests_success"] += 1
                self.metrics["pool_reused" if reused else "pool_created"] += 1
                disposition = Disposition.SUCCESS if attempt == 1 else Disposition.REBUILT_SUCCESS
                if attempt > 1:
                    self.metrics["requests_rebuilt"] += 1
                response = Response(
                    request_id=request.request_id,
                    ok=True,
                    status_code=200,
                    disposition=disposition,
                    node_id=self.node_id,
                    tenant_id=edge.tenant_id,
                    principal=edge.principal,
                    sni=edge.sni,
                    edge_connection_id=edge.connection_id,
                    pool_connection_id=connection.connection_id,
                    route_id=route.route_id,
                    route_version=route.route_version,
                    config_revision=route.config_revision,
                    front_protocol=edge.front_protocol,
                    backend_protocol=connection.negotiated_alpn,
                    backend_generation=endpoint.generation,
                    certificate_fingerprint=edge.cert_fingerprint,
                    trust_epoch=edge.trust_epoch,
                    binding_fingerprint=edge.binding_fingerprint,
                    attempt=attempt,
                    rebuild_count=rebuild_count,
                    backend_echo=echo,
                    events=[{
                        "connection_id": connection.connection_id,
                        "reused": reused,
                        "attempt": attempt,
                        "identity_key": identity.key(),
                    }],
                )
                self.record(
                    request.at_ms,
                    "request_forwarded",
                    request_id=request.request_id,
                    tenant_id=edge.tenant_id,
                    sni=edge.sni,
                    edge_connection_id=edge.connection_id,
                    pool_connection_id=connection.connection_id,
                    route_id=route.route_id,
                    route_version=route.route_version,
                    front_protocol=edge.front_protocol.value,
                    backend_protocol=connection.negotiated_alpn.value,
                    backend_generation=endpoint.generation,
                    reused=reused,
                    attempt=attempt,
                    rebuild_count=rebuild_count,
                )
                return response
            except CapacityExceeded as exc:
                self.metrics["capacity_rejections"] += 1
                self.record(request.at_ms, "request_capacity_rejected",
                            request_id=request.request_id, detail=str(exc))
                return self._failure_response(
                    request, ErrorCode.CAPACITY_EXCEEDED, str(exc),
                    status_code=503, disposition=Disposition.FAILED, edge=edge,
                    rebuild_count=rebuild_count, attempt=attempt,
                )
            except PoolProtocolError as exc:
                last_error = exc
                rebuild_count += 1
                self.metrics["protocol_failures"] += 1
                if bad_connection is not None:
                    self.pool.discard(bad_connection, f"{exc.code.value}: {exc}", now_ms=request.at_ms)
                self.record(
                    request.at_ms,
                    "protocol_failure_rebuild",
                    request_id=request.request_id,
                    code=exc.code.value,
                    reason=str(exc),
                    rebuild_count=rebuild_count,
                    identity_key=identity.key(),
                )
                continue
            except Exception as exc:
                self.metrics["unexpected_errors"] += 1
                self.record(request.at_ms, "request_unexpected_failure",
                            request_id=request.request_id, error=repr(exc))
                return self._failure_response(
                    request, ErrorCode.HANDSHAKE_FAILED, repr(exc),
                    status_code=502, disposition=Disposition.FAILED, edge=edge,
                    rebuild_count=rebuild_count, attempt=attempt,
                )

        self.metrics["requests_failed_after_rebuild"] += 1
        return self._failure_response(
            request,
            ErrorCode.PROTOCOL_REBUILD_FAILED,
            str(last_error) if last_error else "protocol rebuild exhausted",
            status_code=502,
            disposition=Disposition.FAILED,
            edge=edge,
            rebuild_count=rebuild_count,
            attempt=2,
        )

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "config_revision": self.config.revision,
            "edge_connections": self.edges.watermark_dict(),
            "tls_sessions": self.sessions.memory_snapshot(),
            "connection_pool": self.pool.memory_snapshot(),
            "handshake_waiters": self.board.memory_snapshot(),
            "backend_protocol_states": self.backend_states.memory_snapshot(),
        }


class GatewayFleet:
    def __init__(self, initial_snapshot: RouteSnapshot,
                 node_ids: tuple[str, ...] = ("edge-1", "edge-2", "edge-3"),
                 limits: Optional[MemoryLimits] = None) -> None:
        self.node_ids = node_ids
        self.limits = limits
        self.nodes: dict[str, SafeGateway] = {
            node_id: SafeGateway(initial_snapshot, node_id, limits)
            for node_id in node_ids
        }

    def get(self, node_id: str) -> SafeGateway:
        return self.nodes[node_id]

    def memory_snapshot(self) -> dict[str, Any]:
        nodes = [gateway.memory_snapshot() for gateway in self.nodes.values()]
        return {
            "node_count": len(nodes),
            "nodes": nodes,
            "limits": (self.limits or MemoryLimits()).as_dict(),
        }

    def all_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for gateway in self.nodes.values():
            events.extend(gateway.events.list())
        return sorted(events, key=lambda event: (event.get("at_ms", 0), event.get("node_id", "")))

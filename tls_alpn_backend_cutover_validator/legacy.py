"""Deliberately unsafe legacy proxy used as a negative control.

This module reproduces the incident described by the task.  It is not used by
the safe data path and its failures are asserted by tests/acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

from .factory import build_world
from .models import ErrorCode, ProtocolName, Request


@dataclass
class LegacyConnection:
    connection_id: str
    address: tuple[str, int]
    protocol: ProtocolName
    backend_generation: int
    owner_tenant: str
    owner_principal: str
    state: str = "READY"
    created_at_ms: int = 0
    negotiated: bool = True


@dataclass
class LegacySession:
    session_id: str
    tenant_id: str
    principal: str
    sni: str
    protocol: ProtocolName
    certificate_id: str
    trust_epoch: int


class LegacyAddressPool:
    """The original pool keyed only by host:port."""

    def __init__(self) -> None:
        self.by_address: dict[tuple[str, int], list[LegacyConnection]] = {}
        self.created = 0
        self.reused = 0

    def acquire(self, address: tuple[str, int], protocol: ProtocolName,
                backend_generation: int, tenant_id: str, principal: str,
                now_ms: int) -> tuple[LegacyConnection, bool]:
        connections = self.by_address.setdefault(address, [])
        for connection in connections:
            if connection.state == "READY":
                self.reused += 1
                return connection, True
        connection = LegacyConnection(
            connection_id=f"legacy-up-{self.created + 1:04d}",
            address=address,
            protocol=protocol,
            backend_generation=backend_generation,
            owner_tenant=tenant_id,
            owner_principal=principal,
            created_at_ms=now_ms,
        )
        connections.append(connection)
        self.created += 1
        return connection, False

    def fail_and_remove(self, connection: LegacyConnection) -> None:
        connection.state = "FAILED"
        connections = self.by_address.get(connection.address, [])
        if connection in connections:
            connections.remove(connection)


class LegacyProxy:
    def __init__(self, world=None) -> None:
        self.world = world or build_world()
        self.config = self.world.initial
        self.pool = LegacyAddressPool()
        self.sessions: dict[str, LegacySession] = {}
        self.events: list[dict[str, Any]] = []
        self.counters = {
            "requests": 0,
            "cross_tenant_address_reuse": 0,
            "session_cross_tenant_reuse": 0,
            "stale_config_restore": 0,
            "silent_protocol_switch": 0,
            "h2_to_http11_failures": 0,
            "error_responses_delivered": 0,
            "half_new_half_old_forwards": 0,
            "successful_requests": 0,
        }
        self.examples: list[dict[str, Any]] = []
        self._request_seq = 0

    def log(self, at_ms: int, kind: str, **details: Any) -> None:
        self.events.append({"at_ms": at_ms, "kind": kind, **details})

    def apply_config(self, snapshot, at_ms: int, *, source: str = "controller") -> None:
        # The buggy control plane has no monotonic revision fence: the last
        # event wins, including a delayed revision-one snapshot.
        old_revision = self.config.revision
        self.config = snapshot
        self.log(at_ms, "legacy_config_last_write_wins", source=source,
                 old_revision=old_revision, new_revision=snapshot.revision)

    def apply_partial_cutover(self, at_ms: int) -> None:
        """Simulate switching backend/cert but forgetting ALPN/HTTP version."""
        partial_route = replace(
            self.world.initial.routes["route-a"],
            route_version=2,
            config_revision=2,
            certificate_id="cert-a-edge-g2",
            trust_epoch=2,
            endpoint_id="ep-a-backend-g2",
            backend_protocol=ProtocolName.H2,
            upstream_alpn_offers=(ProtocolName.H2,),
            http_version="2",
        )
        snapshot = replace(self.world.initial, revision=2, created_at_ms=at_ms)
        snapshot.routes = dict(self.world.initial.routes)
        snapshot.routes["route-a"] = partial_route
        self.apply_config(snapshot, at_ms, source="partial-backend-cert-cutover")

    def restore_old_protocol_after_success(self, at_ms: int) -> None:
        """Simulate a delayed config fragment restoring only the old protocol."""
        current_route = self.config.routes["route-a"]
        restored_route = replace(
            current_route,
            backend_protocol=ProtocolName.H2,
            upstream_alpn_offers=(ProtocolName.H2,),
            http_version="2",
        )
        restored_routes = dict(self.config.routes)
        restored_routes["route-a"] = restored_route
        self.config = replace(self.config, routes=restored_routes)
        self.log(at_ms, "legacy_delayed_protocol_restore",
                 source="delayed-route-protocol-event", route_id="route-a",
                 restored_protocol=ProtocolName.H2.value,
                 endpoint_id=current_route.endpoint_id)

    def open_client(self, *, client_id: str, tenant_id: str, principal: str, sni: str,
                    offers: tuple[ProtocolName, ...], credential_trust_epoch: int,
                    session_id: Optional[str], at_ms: int) -> LegacySession:
        if session_id and session_id in self.sessions:
            old = self.sessions[session_id]
            if old.tenant_id != tenant_id or old.principal != principal:
                self.counters["session_cross_tenant_reuse"] += 1
                self.examples.append({
                    "type": "SESSION_CROSS_TENANT_REUSE",
                    "at_ms": at_ms,
                    "session_id": session_id,
                    "session_owner": f"{old.tenant_id}/{old.principal}",
                    "presented_as": f"{tenant_id}/{principal}",
                    "sni": sni,
                })
                self.log(at_ms, "legacy_session_cross_tenant", session_id=session_id,
                         owner=old.tenant_id, presented=tenant_id)
            # Legacy session reuse also inherits the old negotiated protocol and
            # certificate generation instead of re-validating the current route.
            return old

        route = self.config.route_for_sni(sni)
        selected = next((p for p in (route.frontend_protocols if route else offers)
                         if p in offers), offers[0])
        cert_id = route.certificate_id if route else "unknown"
        trust_epoch = route.trust_epoch if route else credential_trust_epoch
        session = LegacySession(
            session_id=session_id or f"legacy-sess-{len(self.sessions) + 1:04d}",
            tenant_id=tenant_id,
            principal=principal,
            sni=sni,
            protocol=selected,
            certificate_id=cert_id,
            trust_epoch=trust_epoch,
        )
        self.sessions[session.session_id] = session
        return session

    def send(self, *, tenant_id: str, principal: str, sni: str, at_ms: int,
             session: Optional[LegacySession] = None,
             payload_nonce: str = "legacy-nonce") -> dict[str, Any]:
        self._request_seq += 1
        request_id = f"legacy-req-{self._request_seq:04d}"
        self.counters["requests"] += 1
        snapshot = self.config
        route = snapshot.route_for_sni(sni)
        if route is None:
            self.counters["error_responses_delivered"] += 1
            return {"request_id": request_id, "ok": False, "code": ErrorCode.ROUTE_NOT_FOUND.value}
        endpoint = snapshot.endpoint(route)
        address = (endpoint.host.lower(), endpoint.port)
        configured_protocol = route.backend_protocol
        connection, reused = self.pool.acquire(
            address,
            configured_protocol,
            endpoint.generation,
            tenant_id,
            principal,
            at_ms,
        )

        cross_tenant = connection.owner_tenant != tenant_id or connection.owner_principal != principal
        if cross_tenant and reused:
            self.counters["cross_tenant_address_reuse"] += 1
            self.counters["half_new_half_old_forwards"] += 1
            self.examples.append({
                "type": "CROSS_TENANT_ADDRESS_POOL_REUSE",
                "at_ms": at_ms,
                "request": request_id,
                "address": list(address),
                "connection_id": connection.connection_id,
                "pool_owner": f"{connection.owner_tenant}/{connection.owner_principal}",
                "request_identity": f"{tenant_id}/{principal}",
                "connection_protocol": connection.protocol.value,
                "configured_protocol": configured_protocol.value,
                "route_version": route.route_version,
            })
            self.log(at_ms, "legacy_cross_tenant_pool_mix", request_id=request_id,
                     connection_id=connection.connection_id, address=address,
                     owner=connection.owner_tenant, requester=tenant_id)

        protocol_switched = False
        if connection.protocol != configured_protocol:
            # The legacy pool lets a later config event rewrite the protocol of
            # an already negotiated connection.  This is the delayed restore bug.
            protocol_switched = True
            connection.protocol = configured_protocol
            connection.backend_generation = endpoint.generation
            self.counters["silent_protocol_switch"] += 1
            self.counters["stale_config_restore"] += 1
            self.counters["half_new_half_old_forwards"] += 1
            self.examples.append({
                "type": "DELAYED_CONFIG_PROTOCOL_RESTORE",
                "at_ms": at_ms,
                "request": request_id,
                "connection_id": connection.connection_id,
                "protocol_now": configured_protocol.value,
                "route_revision": snapshot.revision,
                "route_version": route.route_version,
            })
            self.log(at_ms, "legacy_silent_protocol_switch", request_id=request_id,
                     connection_id=connection.connection_id, protocol=configured_protocol.value)

        backend_accepts = configured_protocol in endpoint.supported_protocols
        connection_matches_backend = connection.protocol in endpoint.supported_protocols
        if not backend_accepts or not connection_matches_backend:
            self.counters["h2_to_http11_failures"] += 1
            self.counters["error_responses_delivered"] += 1
            code = ErrorCode.BACKEND_ALPN_MISMATCH.value
            self.examples.append({
                "type": "H2_SENT_TO_HTTP11_BACKEND",
                "at_ms": at_ms,
                "request": request_id,
                "connection_id": connection.connection_id,
                "address": list(address),
                "sent_protocol": connection.protocol.value,
                "backend_supports": [p.value for p in endpoint.supported_protocols],
                "backend_generation": endpoint.generation,
                "cross_tenant": cross_tenant,
                "protocol_switched": protocol_switched,
                "delivered_response": "502 BAD_GATEWAY",
                "code": code,
            })
            self.log(at_ms, "legacy_protocol_error_response", request_id=request_id,
                     code=code, sent=connection.protocol.value,
                     supported=[p.value for p in endpoint.supported_protocols])
            self.pool.fail_and_remove(connection)
            return {
                "request_id": request_id,
                "ok": False,
                "status_code": 502,
                "code": code,
                "delivered_wrong_protocol": True,
                "cross_tenant_mix": cross_tenant,
                "protocol_switched": protocol_switched,
                "connection_id": connection.connection_id,
            }

        self.counters["successful_requests"] += 1
        return {
            "request_id": request_id,
            "ok": True,
            "status_code": 200,
            "connection_id": connection.connection_id,
            "protocol": connection.protocol.value,
            "cross_tenant_mix": cross_tenant,
            "protocol_switched": protocol_switched,
            "payload_nonce": payload_nonce,
        }


def run_legacy_incident(world=None) -> dict[str, Any]:
    """Run the fixed dangerous sequence and return evidence of reproduction."""
    world = world or build_world()
    proxy = LegacyProxy(world)
    a = world.tenant("tenant-a")
    c = world.tenant("tenant-c")
    b = world.tenant("tenant-b")
    console = world.console_tenant

    a_old_session = proxy.open_client(
        client_id="legacy-client-a", tenant_id=a.tenant_id, principal=a.principal,
        sni=a.sni, offers=(ProtocolName.H2, ProtocolName.HTTP_1_1),
        credential_trust_epoch=1, session_id="legacy-sess-a-g1", at_ms=0,
    )
    c_old_session = proxy.open_client(
        client_id="legacy-client-c", tenant_id=c.tenant_id, principal=c.principal,
        sni=c.sni, offers=(ProtocolName.H2, ProtocolName.HTTP_1_1),
        credential_trust_epoch=1, session_id="legacy-sess-c-g1", at_ms=0,
    )
    proxy.open_client(
        client_id="legacy-client-console", tenant_id=console.tenant_id,
        principal=console.principal, sni=console.sni,
        offers=(ProtocolName.H2,), credential_trust_epoch=1,
        session_id="legacy-sess-console", at_ms=0,
    )

    proxy.send(tenant_id=a.tenant_id, principal=a.principal, sni=a.sni,
               at_ms=10, session=a_old_session, payload_nonce="a-baseline-1")
    # C lands on the same 10.20.0.44:8443 address and reuses A's pool connection.
    proxy.send(tenant_id=c.tenant_id, principal=c.principal, sni=c.sni,
               at_ms=20, session=c_old_session, payload_nonce="c-baseline-1")
    proxy.send(tenant_id=b.tenant_id, principal=b.principal, sni=b.sni,
               at_ms=30, payload_nonce="b-baseline-1")
    proxy.send(tenant_id=console.tenant_id, principal=console.principal, sni=console.sni,
               at_ms=40, payload_nonce="console-baseline-1")

    # The first cutover changes backend/certificate but the legacy update does
    # not coherently replace ALPN/HTTP version.  The address-only pool reuses
    # the old h2 connection against the new HTTP/1.1-only endpoint.
    proxy.apply_partial_cutover(at_ms=100)
    proxy.send(tenant_id=a.tenant_id, principal=a.principal, sni=a.sni,
               at_ms=200, session=a_old_session, payload_nonce="a-partial-cutover-old-h2-pool")

    # After the failed pooled connection is removed, a fresh connection follows
    # the coherent target and negotiates HTTP/1.1 successfully.
    proxy.apply_config(world.target, at_ms=250, source="coherent-cutover-controller")
    fresh_a = proxy.send(tenant_id=a.tenant_id, principal=a.principal, sni=a.sni,
                        at_ms=350, payload_nonce="a-new-h1-negotiated")
    assert fresh_a["ok"] is True

    # A delayed protocol fragment then restores h2 while the live endpoint is
    # still generation two / HTTP/1.1-only and the pooled connection is h1.
    proxy.restore_old_protocol_after_success(at_ms=500)
    proxy.send(tenant_id=a.tenant_id, principal=a.principal, sni=a.sni,
               at_ms=600, payload_nonce="a-delayed-old-protocol")

    # Cross-tenant session replay uses A's old session id while presenting B.
    proxy.open_client(
        client_id="legacy-client-b-attack", tenant_id=b.tenant_id, principal=b.principal,
        sni=b.sni, offers=(ProtocolName.H2,), credential_trust_epoch=2,
        session_id="legacy-sess-a-g1", at_ms=650,
    )
    proxy.send(tenant_id=b.tenant_id, principal=b.principal, sni=b.sni,
               at_ms=700, payload_nonce="b-via-a-session")

    required_symptoms = {
        "cross_tenant_address_reuse": 1,
        "session_cross_tenant_reuse": 1,
        "stale_config_restore": 1,
        "silent_protocol_switch": 1,
        "h2_to_http11_failures": 1,
        "error_responses_delivered": 1,
        "half_new_half_old_forwards": 2,
    }
    symptom_checks = {
        key: {"observed": proxy.counters[key], "minimum": minimum,
              "reproduced": proxy.counters[key] >= minimum}
        for key, minimum in required_symptoms.items()
    }
    reproduced = all(item["reproduced"] for item in symptom_checks.values())
    return {
        "reproduced": reproduced,
        "counters": dict(proxy.counters),
        "symptom_checks": symptom_checks,
        "examples": proxy.examples,
        "events": proxy.events,
        "pool_addresses": {
            f"{host}:{port}": [
                {
                    "connection_id": conn.connection_id,
                    "protocol": conn.protocol.value,
                    "owner": f"{conn.owner_tenant}/{conn.owner_principal}",
                    "state": conn.state,
                }
                for conn in connections
            ]
            for (host, port), connections in proxy.pool.by_address.items()
        },
    }

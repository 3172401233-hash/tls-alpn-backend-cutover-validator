"""Canonical UID 81427 incident timeline and safety audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .factory import CANONICAL_SEED, CUTOVER_DEADLINE_MS, World, build_world
from .legacy import run_legacy_incident
from .models import ErrorCode, ProtocolName as P
from .pool import PoolProtocolError
from .proxy import GatewayFleet, SafeGateway


@dataclass
class IncidentReport:
    data: dict[str, Any]

    @property
    def passed(self) -> bool:
        return bool(self.data.get("passed"))

    def to_dict(self) -> dict[str, Any]:
        return self.data


def _memory_violations(fleet_snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    sections = (
        "edge_connections",
        "tls_sessions",
        "connection_pool",
        "handshake_waiters",
        "backend_protocol_states",
    )
    for node in fleet_snapshot["nodes"]:
        for section in sections:
            watermark = node[section]
            if (watermark["entries"] > watermark["max_entries"]
                    or watermark["bytes"] > watermark["max_bytes"]):
                violations.append({
                    "node_id": node["node_id"],
                    "section": section,
                    "entries": watermark["entries"],
                    "max_entries": watermark["max_entries"],
                    "bytes": watermark["bytes"],
                    "max_bytes": watermark["max_bytes"],
                })
    return violations


def run_incident(seed: int = CANONICAL_SEED, *, quick: bool = False) -> IncidentReport:
    world: World = build_world(seed)
    a = world.tenant("tenant-a")
    b = world.tenant("tenant-b")
    c = world.tenant("tenant-c")
    console = world.console_tenant
    affected = {a.route_id, b.route_id, c.route_id}

    fleet = GatewayFleet(
        world.initial,
        node_ids=("edge-1", "edge-2", "edge-3"),
        limits=world.limits,
    )
    g1 = fleet.get("edge-1")
    g2 = fleet.get("edge-2")
    g3 = fleet.get("edge-3")

    handshake_records: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    timed_responses: list[tuple[int, dict[str, Any]]] = []
    attack_cases: list[dict[str, Any]] = []
    schedule: list[dict[str, Any]] = []
    invariant_errors: list[str] = []
    request_seq = 0

    def require(condition: bool, message: str) -> None:
        if not condition:
            invariant_errors.append(message)

    def hello(spec, credential_key: str, at_ms: int, *,
              session_id: Optional[str] = None, ticket: Optional[str] = None,
              client_id: Optional[str] = None,
              offers: tuple[P, ...] = (P.H2, P.HTTP_1_1)):
        from .models import ClientHello

        return ClientHello(
            client_id=client_id or f"client-{spec.tenant_id}",
            sni=spec.sni,
            alpn_offers=offers,
            credential=world.credential(credential_key),
            session_id=session_id,
            ticket=ticket,
            at_ms=at_ms,
        )

    def open(gateway: SafeGateway, spec, credential_key: str, at_ms: int, **kwargs):
        result = gateway.accept_client_hello(hello(spec, credential_key, at_ms, **kwargs))
        handshake_records.append(result.to_dict())
        require(result.accepted, f"handshake failed for {spec.tenant_id} at {at_ms}: {result.reason}")
        return result

    def send(gateway: SafeGateway, edge, spec, at_ms: int, nonce: str,
             *, stream_id: int = 1, tenant_id: Optional[str] = None,
             principal: Optional[str] = None, sni: Optional[str] = None):
        nonlocal request_seq
        request_seq += 1
        from .models import Request

        request = Request(
            request_id=f"req-{request_seq:05d}",
            client_id=f"client-{spec.tenant_id}",
            tenant_id=tenant_id or spec.tenant_id,
            principal=principal or spec.principal,
            sni=sni or spec.sni,
            path=f"/{spec.tenant_id}/{nonce}",
            at_ms=at_ms,
            edge_connection_id=edge.connection_id if edge is not None else None,
            stream_id=stream_id,
            payload_nonce=nonce,
            front_protocol=getattr(edge, "front_protocol", None),
        )
        response = gateway.handle_request(request)
        record = response.to_dict()
        responses.append(record)
        timed_responses.append((at_ms, record))
        return response

    # ---- Baseline generation 1: all affected tenants use h2 ---------------
    a_base = open(g1, a, "tenant-a-g1", 0, client_id="a-primary-baseline")
    e_a_old = a_base.connection
    a_base_1 = send(g1, e_a_old, a, 10, "a-baseline-1")
    a_base_2 = send(g1, e_a_old, a, 20, "a-baseline-2", stream_id=2)
    old_a_pool_id = a_base_1.pool_connection_id
    old_a_pool = g1.pool.connections.get(old_a_pool_id) if old_a_pool_id else None

    c_base = open(g1, c, "tenant-c-g1", 0, client_id="c-primary-baseline")
    e_c_old = c_base.connection
    send(g1, e_c_old, c, 30, "c-baseline-1")
    send(g1, e_c_old, c, 40, "c-baseline-2", stream_id=2)

    b_base = open(g1, b, "tenant-b-g1", 0, client_id="b-primary-baseline")
    send(g1, b_base.connection, b, 50, "b-baseline-1")

    console_base = open(g1, console, "tenant-console-g1", 0,
                        client_id="console-primary-baseline", offers=(P.H2,))
    e_console = console_base.connection
    send(g1, e_console, console, 60, "console-baseline-1")
    send(g1, e_console, console, 70, "console-baseline-2", stream_id=2)

    # Baseline traffic on the other two rollout nodes.
    a_g2_base = open(g2, a, "tenant-a-g1", 0, client_id="a-edge2-baseline")
    send(g2, a_g2_base.connection, a, 10, "a-baseline-edge2")
    console_g2_base = open(g2, console, "tenant-console-g1", 0,
                           client_id="console-edge2-baseline", offers=(P.H2,))
    send(g2, console_g2_base.connection, console, 20, "console-baseline-edge2")

    a_g3_base = open(g3, a, "tenant-a-g1", 0, client_id="a-edge3-baseline")
    e_a_g3_old = a_g3_base.connection
    send(g3, e_a_g3_old, a, 10, "a-baseline-edge3")
    console_g3_base = open(g3, console, "tenant-console-g1", 0,
                           client_id="console-edge3-baseline", offers=(P.H2,))
    e_console_g3 = console_g3_base.connection
    send(g3, e_console_g3, console, 20, "console-baseline-edge3")

    # ---- Rolling coherent cutover -----------------------------------------
    ev1 = g1.cutover(world.target, at_ms=100, affected_route_ids=affected,
                     old_snapshot=world.initial, event_id="cutover-edge-1-r2")
    schedule.append({"node_id": "edge-1", "applied_at_ms": 100, "accepted": ev1.accepted})
    require(ev1.accepted, "edge-1 cutover snapshot was not accepted")

    old_edge_rejection = send(g1, e_a_old, a, 150, "a-old-edge-after-cutover")
    require(not old_edge_rejection.ok and old_edge_rejection.error_code == ErrorCode.EDGE_DRAINING,
            "old affected edge accepted a new stream after cutover")
    attack_cases.append({
        "case": "OLD_EDGE_NEW_STREAM_BLOCKED",
        "at_ms": 150,
        "response_code": old_edge_rejection.error_code.value if old_edge_rejection.error_code else None,
        "passed": old_edge_rejection.error_code == ErrorCode.EDGE_DRAINING,
    })
    g1.close_drained_connections(160)

    old_pool_blocked = None
    if old_a_pool is not None:
        try:
            g1.pool.begin_stream(old_a_pool, 170)
        except PoolProtocolError as exc:
            old_pool_blocked = exc.code.value
    require(old_pool_blocked == ErrorCode.OLD_CONNECTION_NEW_STREAM.value,
            "old pooled connection could still accept a stream after drain")
    attack_cases.append({
        "case": "OLD_POOL_CONNECTION_NEW_STREAM_BLOCKED",
        "at_ms": 170,
        "code": old_pool_blocked,
        "passed": old_pool_blocked == ErrorCode.OLD_CONNECTION_NEW_STREAM.value,
    })

    # Client reuses the old G1 session ticket; safe guard fences the binding
    # generation and performs a full current-cert/trust handshake.
    a_new = open(
        g1, a, "tenant-a-g2", 200,
        session_id=a_base.session_id,
        ticket=a_base.session_ticket,
        client_id="a-primary-reused-old-session",
    )
    e_a_new = a_new.connection
    require(a_new.mode.value == "FULL_AFTER_SESSION_FENCE",
            f"old A session was not fenced: {a_new.mode}")
    require(a_new.fence_code in {ErrorCode.SESSION_REVOKED, ErrorCode.SESSION_BINDING_MISMATCH},
            f"unexpected A session fence code: {a_new.fence_code}")
    require(e_a_new.certificate_id == a.new_cert_id, "A did not select new certificate")
    require(e_a_new.cert_fingerprint == world.target.certificates[a.new_cert_id].fingerprint,
            "A certificate fingerprint mismatch")
    require(e_a_new.trust_epoch == 2 and e_a_new.route_version == 2,
            "A new edge binding did not carry trust/route generation 2")
    attack_cases.append({
        "case": "OLD_TLS_SESSION_BINDING_FENCED",
        "at_ms": 200,
        "mode": a_new.mode.value,
        "fence_code": a_new.fence_code.value if a_new.fence_code else None,
        "new_certificate_id": e_a_new.certificate_id,
        "new_trust_epoch": e_a_new.trust_epoch,
        "passed": True,
    })

    a_identity = g1._identity_for_edge(
        e_a_new, g1.config.current.routes[a.route_id], g1.config.current
    )
    g1.inject_handshake_fault(
        a_identity.key(), times=1, code=ErrorCode.BACKEND_ALPN_MISMATCH
    )
    rebuilt = send(g1, e_a_new, a, 300, "a-new-h1-rebuild")
    require(rebuilt.ok and rebuilt.disposition.value == "REBUILT_SUCCESS",
            f"protocol failure was not rebuilt successfully: {rebuilt.to_dict()}")
    require(rebuilt.attempt == 2 and rebuilt.rebuild_count == 1,
            "rebuild attempt accounting incorrect")
    require(rebuilt.backend_protocol == P.HTTP_1_1, "A rebuilt connection did not negotiate HTTP/1.1")
    require(rebuilt.backend_generation == 2, "A rebuilt connection did not use backend generation 2")
    attack_cases.append({
        "case": "PROTOCOL_FAILURE_EXPLICIT_REBUILD",
        "at_ms": 300,
        "request_id": rebuilt.request_id,
        "first_error": ErrorCode.BACKEND_ALPN_MISMATCH.value,
        "final_backend_protocol": rebuilt.backend_protocol.value if rebuilt.backend_protocol else None,
        "pool_connection_id": rebuilt.pool_connection_id,
        "passed": rebuilt.ok and rebuilt.disposition.value == "REBUILT_SUCCESS",
    })

    a_reuse = send(g1, e_a_new, a, 350, "a-new-h1-reuse")
    require(a_reuse.ok and a_reuse.backend_protocol == P.HTTP_1_1,
            "A subsequent stream did not remain on the H1 generation-2 binding")

    b_new = open(g1, b, "tenant-b-g2", 400, session_id=b_base.session_id,
                 ticket=b_base.session_ticket, client_id="b-primary-new")
    send(g1, b_new.connection, b, 450, "b-new-h2")

    c_new = open(g1, c, "tenant-c-g2", 500, session_id=c_base.session_id,
                 ticket=c_base.session_ticket, client_id="c-primary-new")
    e_c_new = c_new.connection
    c_new_response = send(g1, e_c_new, c, 550, "c-new-h1")
    require(c_new_response.ok and c_new_response.backend_protocol == P.HTTP_1_1,
            "C did not move to HTTP/1.1 generation 2")

    stale_event = g1.receive_config(
        world.initial, at_ms=600, source="delayed-revision-1",
        event_id="delayed-old-snapshot-edge1",
    )
    require(not stale_event.accepted and stale_event.error_code == ErrorCode.STALE_CONFIG_REVISION,
            "delayed old configuration was accepted on edge-1")
    attack_cases.append({
        "case": "DELAYED_STALE_CONFIG_FENCED",
        "at_ms": 600,
        "revision": stale_event.snapshot.revision,
        "error_code": stale_event.error_code.value if stale_event.error_code else None,
        "passed": not stale_event.accepted,
    })

    after_stale_a = send(g1, e_a_new, a, 650, "a-after-delayed-config")
    require(after_stale_a.ok and after_stale_a.route_version == 2
            and after_stale_a.backend_protocol == P.HTTP_1_1,
            "delayed configuration restored old A protocol")
    send(g1, e_c_new, c, 700, "c-after-delayed-config")

    # Present A's fresh active session ticket while authenticating as B.
    cross_hello = hello(
        b, "tenant-b-g2", 800,
        session_id=a_new.session_id,
        ticket=a_new.session_ticket,
        client_id="b-cross-tenant-session-attack",
    )
    cross_result = g1.accept_client_hello(cross_hello)
    require(cross_result.accepted, "cross-tenant session attack caused safe B fallback handshake failure")
    require(cross_result.mode == HandshakeModeEnum.FULL_AFTER_SESSION_FENCE,
            "cross-tenant session was resumed")
    require(cross_result.fence_code == ErrorCode.SESSION_TENANT_MISMATCH,
            f"cross-tenant fence code wrong: {cross_result.fence_code}")
    require(cross_result.connection is not None and cross_result.connection.tenant_id == b.tenant_id,
            "cross-tenant fallback connection inherited A identity")
    attack_cases.append({
        "case": "SESSION_CROSS_TENANT_REUSE_BLOCKED",
        "at_ms": 800,
        "fence_code": cross_result.fence_code.value if cross_result.fence_code else None,
        "new_identity": f"{cross_result.connection.tenant_id}/{cross_result.connection.principal}",
        "passed": cross_result.fence_code == ErrorCode.SESSION_TENANT_MISMATCH,
    })
    send(g1, cross_result.connection, b, 850, "b-after-cross-session-fence")

    shared_connections = g1.pool.connections_for_address("10.20.0.44", 8443)
    shared_keys = {connection.identity.key() for connection in shared_connections}
    shared_tenants = {connection.identity.tenant_id for connection in shared_connections}
    require(len(shared_keys) >= 2 and {"tenant-a", "tenant-c"} <= shared_tenants,
            f"shared address pool did not retain tenant-isolated keys: {shared_tenants}")
    pool_audit = []
    for gateway in fleet.nodes.values():
        pool_audit.extend(gateway.pool.audit_identity_consistency())
    require(not pool_audit, f"pool identity audit violations: {pool_audit}")

    # ---- Rolling rollout to edge-2 and edge-3 -----------------------------
    ev2 = g2.cutover(world.target, at_ms=900, affected_route_ids=affected,
                     old_snapshot=world.initial, event_id="cutover-edge-2-r2")
    schedule.append({"node_id": "edge-2", "applied_at_ms": 900, "accepted": ev2.accepted})
    require(ev2.accepted, "edge-2 cutover rejected")

    a_g2_new = open(g2, a, "tenant-a-g2", 1000, client_id="a-edge2-new")
    a_g2_resp = send(g2, a_g2_new.connection, a, 1050, "a-edge2-h1")
    require(a_g2_resp.ok and a_g2_resp.backend_protocol == P.HTTP_1_1,
            "edge-2 A did not use H1 generation 2")
    stale_g2 = g2.receive_config(world.initial, at_ms=1100,
                                 source="delayed-revision-1", event_id="stale-edge2")
    require(not stale_g2.accepted, "edge-2 accepted stale configuration")
    console_g2_resp = send(g2, console_g2_base.connection, console, 1150,
                           "console-edge2-during-cutover")
    require(console_g2_resp.ok and console_g2_resp.backend_protocol == P.H2
            and console_g2_resp.backend_generation == 1,
            "unaffected console route on edge-2 changed generation/protocol")

    # edge-3 remains on generation 1 until its late rolling cutover.
    late_a_old = send(g3, e_a_g3_old, a, 1500, "a-edge3-still-g1")
    require(late_a_old.ok and late_a_old.backend_protocol == P.H2
            and late_a_old.backend_generation == 1,
            "late node edge-3 did not preserve its old coherent generation")
    console_g3_mid = send(g3, e_console_g3, console, 2000, "console-edge3-mid")
    require(console_g3_mid.ok, "console on edge-3 failed before cutover")

    ev3 = g3.cutover(world.target, at_ms=2600, affected_route_ids=affected,
                     old_snapshot=world.initial, event_id="cutover-edge-3-r2")
    schedule.append({"node_id": "edge-3", "applied_at_ms": 2600, "accepted": ev3.accepted})
    require(ev3.accepted, "edge-3 cutover rejected")
    g3.close_drained_connections(2620)
    convergence_ms = 2620

    a_g3_new = open(g3, a, "tenant-a-g2", 2700, client_id="a-edge3-new")
    a_g3_resp = send(g3, a_g3_new.connection, a, 2750, "a-edge3-h1-after-cutover")
    require(a_g3_resp.ok and a_g3_resp.backend_protocol == P.HTTP_1_1,
            "edge-3 A did not converge to H1 generation 2")
    console_g3_after = send(g3, e_console_g3, console, 2800, "console-edge3-after-cutover")
    require(console_g3_after.ok and console_g3_after.backend_protocol == P.H2
            and console_g3_after.backend_generation == 1,
            "console on edge-3 was affected by A/B/C cutover")

    console_final = send(g1, e_console, console, 2850, "console-final")
    require(console_final.ok and console_final.backend_generation == 1,
            "primary console route failed at end of incident")

    # ---- Cross-cutting audit ----------------------------------------------
    memory_snapshot = fleet.memory_snapshot()
    memory_violations = _memory_violations(memory_snapshot)
    require(not memory_violations, f"memory ceiling violations: {memory_violations}")

    for at_ms, response in timed_responses:
        if not response["ok"]:
            continue
        echo = response.get("backend_echo", {})
        require(response["backend_protocol"] == echo.get("backend_alpn"),
                f"response {response['request_id']} protocol/echo mismatch")
        require(response["tenant_id"] == echo.get("tenant_id"),
                f"response {response['request_id']} tenant echo mismatch")
        require(response["principal"] == echo.get("principal"),
                f"response {response['request_id']} principal echo mismatch")
        require(not response.get("delivered_wrong_protocol"),
                f"response {response['request_id']} delivered wrong protocol")
        require(not response.get("cross_tenant_mix"),
                f"response {response['request_id']} contains cross-tenant mix")

    success_responses = [item for item in responses if item["ok"]]
    rebuilt_responses = [item for item in responses if item["disposition"] == "REBUILT_SUCCESS"]
    expected_rejections = [
        item for item in responses
        if item["error_code"] in {
            ErrorCode.EDGE_DRAINING.value,
            ErrorCode.SESSION_TENANT_MISMATCH.value,
        }
    ]
    stale_rejections = sum(
        1 for gateway in fleet.nodes.values()
        for event in gateway.events.list()
        if event.get("kind") == "config_received" and event.get("accepted") is False
        or event.get("kind") == "cutover_rejected"
    )
    cross_session_blocks = sum(
        gateway.sessions.cross_tenant_rejections for gateway in fleet.nodes.values()
    )
    total_metrics = {}
    for gateway in fleet.nodes.values():
        for key, value in gateway.metrics.items():
            total_metrics[key] = total_metrics.get(key, 0) + value
    unexpected = total_metrics.get("unexpected_errors", 0)
    require(unexpected == 0, f"unexpected gateway errors: {unexpected}")

    legacy_report = run_legacy_incident(world)
    require(legacy_report["reproduced"], "legacy negative control did not reproduce symptoms")

    evidence = {
        "cutover_convergence_ms": convergence_ms,
        "cutover_deadline_ms": CUTOVER_DEADLINE_MS,
        "convergence_within_deadline": convergence_ms <= CUTOVER_DEADLINE_MS,
        "schedule": schedule,
        "handshakes_accepted": sum(1 for item in handshake_records if item["accepted"]),
        "handshake_modes": _count_modes(handshake_records),
        "requests_recorded": len(responses),
        "successful_forwarded": len(success_responses),
        "rebuilt_after_protocol_failure": len(rebuilt_responses),
        "expected_rejections": len(expected_rejections),
        "stale_config_rejections": stale_rejections,
        "cross_tenant_session_blocks": cross_session_blocks,
        "shared_address_pool_keys": sorted(shared_keys),
        "shared_address_tenants": sorted(shared_tenants),
        "pool_identity_audit_violations": pool_audit,
        "memory_violations": memory_violations,
        "gateway_metrics": total_metrics,
        "attack_cases": attack_cases,
        "legacy_symptoms_reproduced": legacy_report["reproduced"],
        "legacy_counters": legacy_report["counters"],
    }
    passed = (
        not invariant_errors
        and evidence["convergence_within_deadline"]
        and len(rebuilt_responses) >= 1
        and stale_rejections >= 2
        and cross_session_blocks >= 1
        and not pool_audit
        and not memory_violations
        and legacy_report["reproduced"]
    )

    return IncidentReport({
        "passed": passed,
        "seed": seed,
        "quick": quick,
        "invariant_errors": invariant_errors,
        "evidence": evidence,
        "handshakes": handshake_records,
        "responses": responses,
        "legacy": legacy_report,
        "memory": memory_snapshot,
        "events": fleet.all_events(),
    })


def _count_modes(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        mode = record.get("mode", "UNKNOWN")
        counts[mode] = counts.get(mode, 0) + 1
    return counts


# Local alias avoids importing the enum twice in the narrative helper above.
from .models import HandshakeMode as HandshakeModeEnum  # noqa: E402

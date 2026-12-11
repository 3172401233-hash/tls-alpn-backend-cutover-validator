"""Deterministic multi-seed chaos campaign for the cutover state machine."""

from __future__ import annotations

import random
from typing import Any

from .bounded import MemoryLimits
from .factory import World, build_world
from .models import ClientHello, ErrorCode, Request
from .proxy import GatewayFleet, SafeGateway
from .scenario import _memory_violations


DEFAULT_SEEDS = (81427, 81428, 81429, 81430, 81431, 81432)


def _hello(world: World, spec, credential_key: str, at_ms: int, *,
           session_id: str | None = None, ticket: str | None = None) -> ClientHello:
    from .models import ProtocolName as P

    return ClientHello(
        client_id=f"chaos-{spec.tenant_id}",
        sni=spec.sni,
        alpn_offers=(P.H2, P.HTTP_1_1),
        credential=world.credential(credential_key),
        session_id=session_id,
        ticket=ticket,
        at_ms=at_ms,
    )


def _send(gateway: SafeGateway, edge, spec, at_ms: int, sequence: int) -> dict[str, Any]:
    request = Request(
        request_id=f"chaos-req-{sequence:06d}",
        client_id=f"chaos-client-{spec.tenant_id}",
        tenant_id=spec.tenant_id,
        principal=spec.principal,
        sni=spec.sni,
        path=f"/chaos/{sequence}",
        at_ms=at_ms,
        edge_connection_id=edge.connection_id,
        stream_id=sequence % 100 + 1,
        payload_nonce=f"nonce-{sequence:08x}",
        front_protocol=edge.front_protocol,
    )
    return gateway.handle_request(request).to_dict()


def run_chaos(*, seeds: tuple[int, ...] = DEFAULT_SEEDS,
              requests_per_seed: int = 220, quick: bool = False) -> dict[str, Any]:
    if quick:
        seeds = (81427, 81428)
        requests_per_seed = 70

    episodes: list[dict[str, Any]] = []
    total_requests = 0
    total_success = 0
    total_rebuilt = 0
    total_reconnects = 0
    total_stale = 0
    total_cross_blocks = 0
    total_violations = 0
    max_convergence_ms = 0

    for seed in seeds:
        rng = random.Random(seed)
        world = build_world(seed)
        limits = MemoryLimits()
        fleet = GatewayFleet(world.initial, ("chaos-1", "chaos-2"), limits)
        gateways = list(fleet.nodes.values())
        specs = list(world.tenants) + [world.console_tenant]
        affected_ids = {spec.route_id for spec in world.tenants}

        actors: list[dict[str, Any]] = []
        for spec in specs:
            gateway = rng.choice(gateways)
            is_affected = spec.tenant_id != "tenant-console"
            old_key = f"{spec.tenant_id}-g1"
            new_key = f"{spec.tenant_id}-g2" if is_affected else old_key
            result = gateway.accept_client_hello(_hello(world, spec, old_key, 0))
            if not result.accepted or result.connection is None:
                raise RuntimeError(f"chaos baseline handshake failed for {spec.tenant_id}")
            actors.append({
                "spec": spec,
                "gateway": gateway,
                "edge": result.connection,
                "old_key": old_key,
                "new_key": new_key,
                "session_id": result.session_id,
                "ticket": result.session_ticket,
                "reconnects": 0,
            })

        cutover_at = {
            gateway.node_id: rng.randint(120, 650)
            for gateway in gateways
        }
        max_convergence_ms = max(max_convergence_ms, max(cutover_at.values()))
        applied: set[str] = set()
        violations: list[str] = []
        applied_at: dict[str, int] = {}
        episode_success = 0
        episode_rebuilt = 0
        episode_reconnects = 0
        episode_stale = 0
        episode_cross_blocks = 0
        sequence = 0
        duration_ms = 2200 if not quick else 1200

        for now in range(0, duration_ms, 20):
            for gateway in gateways:
                if gateway.node_id not in applied and now >= cutover_at[gateway.node_id]:
                    event = gateway.cutover(
                        world.target,
                        at_ms=now,
                        affected_route_ids=affected_ids,
                        old_snapshot=world.initial,
                        event_id=f"chaos-cutover-{seed}-{gateway.node_id}",
                    )
                    applied.add(gateway.node_id)
                    applied_at[gateway.node_id] = now
                    if not event.accepted:
                        violations.append(f"cutover rejected on {gateway.node_id}")

            if len(applied) == len(gateways) and rng.random() < 0.025:
                gateway = rng.choice(gateways)
                event = gateway.receive_config(
                    world.initial, at_ms=now,
                    source=f"chaos-delayed-{seed}",
                    event_id=f"chaos-stale-{seed}-{now}",
                )
                if not event.accepted and event.error_code == ErrorCode.STALE_CONFIG_REVISION:
                    episode_stale += 1
                else:
                    violations.append("chaos stale configuration was accepted")

            for _ in range(rng.randint(1, 3)):
                if sequence >= requests_per_seed:
                    break
                actor = rng.choice(actors)
                spec = actor["spec"]
                gateway: SafeGateway = actor["gateway"]
                sequence += 1
                response = _send(gateway, actor["edge"], spec, now, sequence)

                if (not response["ok"]
                        and response.get("error_code") == ErrorCode.EDGE_DRAINING.value):
                    reconnect = gateway.accept_client_hello(_hello(
                        world, spec, actor["new_key"], now,
                        session_id=actor["session_id"], ticket=actor["ticket"],
                    ))
                    if not reconnect.accepted or reconnect.connection is None:
                        violations.append(
                            f"reconnect failed for {spec.tenant_id}: {reconnect.reason}"
                        )
                        continue
                    actor["edge"] = reconnect.connection
                    actor["session_id"] = reconnect.session_id
                    actor["ticket"] = reconnect.session_ticket
                    actor["reconnects"] += 1
                    episode_reconnects += 1

                    if spec.tenant_id == "tenant-a":
                        route = gateway.config.current.routes[spec.route_id]
                        identity = gateway._identity_for_edge(
                            reconnect.connection, route, gateway.config.current
                        )
                        gateway.inject_handshake_fault(
                            identity.key(), times=1,
                            code=ErrorCode.BACKEND_ALPN_MISMATCH,
                        )

                    sequence += 1
                    response = _send(gateway, actor["edge"], spec, now + 1, sequence)

                total_requests += 1
                if response["ok"]:
                    episode_success += 1
                    total_success += 1
                    if response["disposition"] == "REBUILT_SUCCESS":
                        episode_rebuilt += 1
                        total_rebuilt += 1
                    echo = response.get("backend_echo", {})
                    if response["tenant_id"] != echo.get("tenant_id"):
                        violations.append(f"tenant echo mismatch in seed {seed}")
                    if response["backend_protocol"] != echo.get("backend_alpn"):
                        violations.append(f"ALPN echo mismatch in seed {seed}")
                    if response.get("cross_tenant_mix") or response.get("delivered_wrong_protocol"):
                        violations.append(f"unsafe response marker in seed {seed}")
                else:
                    violations.append(
                        f"failed chaos request seed={seed} seq={sequence} "
                        f"code={response.get('error_code')} reason={response.get('reason')}"
                    )

            a_actor = next(actor for actor in actors if actor["spec"].tenant_id == "tenant-a")
            b_spec = world.tenant("tenant-b")
            if a_actor["reconnects"] > 0 and rng.random() < 0.012:
                attack_gateway: SafeGateway = a_actor["gateway"]
                attack = attack_gateway.accept_client_hello(_hello(
                    world, b_spec, "tenant-b-g2", now,
                    session_id=a_actor["session_id"], ticket=a_actor["ticket"],
                ))
                if (attack.accepted
                        and attack.fence_code == ErrorCode.SESSION_TENANT_MISMATCH):
                    episode_cross_blocks += 1
                else:
                    violations.append("chaos cross-tenant session was not fenced")

        pool_violations: list[dict[str, Any]] = []
        for gateway in gateways:
            pool_violations.extend(gateway.pool.audit_identity_consistency())
        memory_violations = _memory_violations(fleet.memory_snapshot())
        if pool_violations:
            violations.append(f"pool audit violations: {pool_violations}")
        if memory_violations:
            violations.append(f"memory violations: {memory_violations}")

        total_stale += episode_stale
        total_cross_blocks += episode_cross_blocks
        total_reconnects += episode_reconnects
        total_violations += len(violations)
        episode = {
            "seed": seed,
            "requests": sequence,
            "successful": episode_success,
            "rebuilt": episode_rebuilt,
            "edge_reconnects": episode_reconnects,
            "stale_config_rejections": episode_stale,
            "cross_tenant_session_blocks": episode_cross_blocks,
            "cutover_times_ms": cutover_at,
            "cutover_applied_at_ms": applied_at,
            "pool_violations": pool_violations,
            "memory_violations": memory_violations,
            "violations": violations,
            "passed": not violations and episode_success >= requests_per_seed * 0.9,
        }
        episodes.append(episode)

    passed_all = all(episode["passed"] for episode in episodes) and total_violations == 0
    return {
        "passed_all": passed_all,
        "seeds": list(seeds),
        "episodes": episodes,
        "totals": {
            "requests": total_requests,
            "successful": total_success,
            "success_rate": round(total_success / max(1, total_requests), 6),
            "rebuilt_after_protocol_failure": total_rebuilt,
            "edge_reconnects": total_reconnects,
            "stale_config_rejections": total_stale,
            "cross_tenant_session_blocks": total_cross_blocks,
            "violations": total_violations,
            "max_cutover_ms": max_convergence_ms,
        },
    }

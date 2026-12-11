"""Deterministic canonical cutover world construction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .bounded import MemoryLimits
from .models import (
    CertificateIdentity,
    ClientCredential,
    BackendEndpoint,
    ProtocolName as P,
    Route,
    RouteSnapshot,
    TrustGeneration,
)
from .security import fingerprint

CANONICAL_SEED = 81427
CUTOVER_DEADLINE_MS = 3_000


@dataclass(frozen=True)
class TenantSpec:
    tenant_id: str
    sni: str
    principal: str
    route_id: str
    old_cert_id: str
    new_cert_id: str
    old_endpoint_id: str
    new_endpoint_id: str
    shared_address: bool = False
    switches_backend_protocol: bool = False


@dataclass
class World:
    seed: int
    limits: MemoryLimits
    initial: RouteSnapshot
    target: RouteSnapshot
    tenants: tuple[TenantSpec, ...]
    credentials: dict[str, ClientCredential] = field(default_factory=dict)
    console_tenant: TenantSpec = None  # type: ignore[assignment]
    cutover_deadline_ms: int = CUTOVER_DEADLINE_MS

    def credential(self, key: str) -> ClientCredential:
        return self.credentials[key]

    def tenant(self, tenant_id: str) -> TenantSpec:
        return next(item for item in self.tenants if item.tenant_id == tenant_id)


def client_credential(*, key: str, tenant_id: str, principal: str,
                     cert_id: str, trust_epoch: int) -> ClientCredential:
    cert_fingerprint = fingerprint("client-certificate", {
        "credential_key": key,
        "tenant_id": tenant_id,
        "principal": principal,
        "cert_id": cert_id,
        "trust_epoch": trust_epoch,
        "key_algorithm": "ecdsa-p256",
    })
    return ClientCredential(
        tenant_id=tenant_id,
        principal=principal,
        cert_id=cert_id,
        cert_fingerprint=cert_fingerprint,
        trust_epoch=trust_epoch,
        valid_from_ms=0,
        expires_at_ms=10_000_000_000,
    )


def _edge_cert(cert_id: str, generation: int, sni: str, sans: tuple[str, ...]) -> CertificateIdentity:
    return CertificateIdentity.create(
        cert_id=cert_id,
        generation=generation,
        subject_sni=sni,
        sans=sans,
        issued_at_ms=0,
        expires_at_ms=10_000_000_000,
    )


def _backend_cert(cert_id: str, upstream_sni: str) -> CertificateIdentity:
    return CertificateIdentity.create(
        cert_id=cert_id,
        generation=1 if "g1" in cert_id else 2,
        subject_sni=upstream_sni,
        sans=(upstream_sni,),
        issued_at_ms=0,
        expires_at_ms=10_000_000_000,
    )


def _endpoint(endpoint_id: str, cluster_id: str, generation: int, host: str, port: int,
               upstream_sni: str, protocols: tuple[P, ...], cert_id: str) -> BackendEndpoint:
    return BackendEndpoint(
        endpoint_id=endpoint_id,
        cluster_id=cluster_id,
        generation=generation,
        host=host,
        port=port,
        upstream_sni=upstream_sni,
        supported_protocols=protocols,
        certificate=_backend_cert(cert_id, upstream_sni),
    )


def _route(*, route_id: str, version: int, config_revision: int, sni: str,
           tenant_id: str, principal: str, cert_id: str, trust_epoch: int,
           cluster_id: str, endpoint_id: str, backend_protocol: P,
           listener_id: str = "edge-listener-443") -> Route:
    return Route(
        route_id=route_id,
        route_version=version,
        sni_pattern=sni,
        tenant_id=tenant_id,
        allowed_principals=(principal,),
        listener_id=listener_id,
        frontend_protocols=(P.H2, P.HTTP_1_1),
        certificate_id=cert_id,
        trust_epoch=trust_epoch,
        config_revision=config_revision,
        backend_cluster_id=cluster_id,
        endpoint_id=endpoint_id,
        backend_protocol=backend_protocol,
        upstream_alpn_offers=(backend_protocol,),
        http_version=backend_protocol.http_version,
        active=True,
    )


def build_world(seed: int = CANONICAL_SEED, *, limits: Optional[MemoryLimits] = None) -> World:
    limits = limits or MemoryLimits()

    tenants = (
        TenantSpec(
            tenant_id="tenant-a",
            sni="a.edge.test",
            principal="svc-a",
            route_id="route-a",
            old_cert_id="cert-a-edge-g1",
            new_cert_id="cert-a-edge-g2",
            old_endpoint_id="ep-a-backend-g1",
            new_endpoint_id="ep-a-backend-g2",
            shared_address=True,
            switches_backend_protocol=True,
        ),
        TenantSpec(
            tenant_id="tenant-b",
            sni="b.edge.test",
            principal="svc-b",
            route_id="route-b",
            old_cert_id="cert-b-edge-g1",
            new_cert_id="cert-b-edge-g2",
            old_endpoint_id="ep-b-backend-g1",
            new_endpoint_id="ep-b-backend-g2",
            shared_address=False,
            switches_backend_protocol=False,
        ),
        TenantSpec(
            tenant_id="tenant-c",
            sni="shared.edge.test",
            principal="svc-c",
            route_id="route-c",
            old_cert_id="cert-c-shared-edge-g1",
            new_cert_id="cert-c-shared-edge-g2",
            old_endpoint_id="ep-c-backend-g1",
            new_endpoint_id="ep-c-backend-g2",
            shared_address=True,
            switches_backend_protocol=True,
        ),
    )
    console = TenantSpec(
        tenant_id="tenant-console",
        sni="console.edge.test",
        principal="svc-console",
        route_id="route-console",
        old_cert_id="cert-console-edge-g1",
        new_cert_id="cert-console-edge-g1",
        old_endpoint_id="ep-console-backend-g1",
        new_endpoint_id="ep-console-backend-g1",
        shared_address=False,
        switches_backend_protocol=False,
    )

    certificates: dict[str, CertificateIdentity] = {
        "cert-a-edge-g1": _edge_cert(
            "cert-a-edge-g1", 1, "a.edge.test",
            ("a.edge.test", "shared.edge.test"),
        ),
        "cert-a-edge-g2": _edge_cert(
            "cert-a-edge-g2", 2, "a.edge.test",
            ("a.edge.test", "shared.edge.test"),
        ),
        "cert-b-edge-g1": _edge_cert("cert-b-edge-g1", 1, "b.edge.test", ("b.edge.test",)),
        "cert-b-edge-g2": _edge_cert("cert-b-edge-g2", 2, "b.edge.test", ("b.edge.test",)),
        "cert-c-shared-edge-g1": _edge_cert(
            "cert-c-shared-edge-g1", 1, "shared.edge.test", ("shared.edge.test",)
        ),
        "cert-c-shared-edge-g2": _edge_cert(
            "cert-c-shared-edge-g2", 2, "shared.edge.test", ("shared.edge.test",)
        ),
        "cert-console-edge-g1": _edge_cert(
            "cert-console-edge-g1", 1, "console.edge.test", ("console.edge.test",)
        ),
        "cert-a-backend-g1": _backend_cert("cert-a-backend-g1", "backend-a.internal"),
        "cert-a-backend-g2": _backend_cert("cert-a-backend-g2", "backend-a-v2.internal"),
        "cert-b-backend-g1": _backend_cert("cert-b-backend-g1", "backend-b.internal"),
        "cert-b-backend-g2": _backend_cert("cert-b-backend-g2", "backend-b-v2.internal"),
        "cert-c-backend-g1": _backend_cert("cert-c-backend-g1", "backend-c.internal"),
        "cert-c-backend-g2": _backend_cert("cert-c-backend-g2", "backend-c-v2.internal"),
        "cert-console-backend-g1": _backend_cert(
            "cert-console-backend-g1", "console-backend.internal"
        ),
    }

    credentials: dict[str, ClientCredential] = {}
    for spec in (*tenants, console):
        old_key = f"{spec.tenant_id}-g1"
        new_key = f"{spec.tenant_id}-g2" if spec.tenant_id != "tenant-console" else old_key
        credentials[old_key] = client_credential(
            key=old_key,
            tenant_id=spec.tenant_id,
            principal=spec.principal,
            cert_id=f"client-{spec.tenant_id}-g1",
            trust_epoch=1,
        )
        if spec.tenant_id != "tenant-console":
            credentials[new_key] = client_credential(
                key=new_key,
                tenant_id=spec.tenant_id,
                principal=spec.principal,
                cert_id=f"client-{spec.tenant_id}-g2",
                trust_epoch=2,
            )
        else:
            credentials[new_key] = credentials[old_key]

    trust1 = TrustGeneration.create(
        "trust-edge",
        1,
        principals=[spec.principal for spec in (*tenants, console)],
        client_cert_fingerprints=[credentials[f"{spec.tenant_id}-g1"].cert_fingerprint
                                  for spec in (*tenants, console)],
        activated_at_ms=0,
    )
    trust2 = TrustGeneration.create(
        "trust-edge",
        2,
        principals=[spec.principal for spec in tenants],
        client_cert_fingerprints=[credentials[f"{spec.tenant_id}-g2"].cert_fingerprint
                                  for spec in tenants],
        activated_at_ms=100,
    )
    trusts = {1: trust1, 2: trust2}

    endpoints: dict[str, BackendEndpoint] = {
        "ep-a-backend-g1": _endpoint(
            "ep-a-backend-g1", "cluster-a", 1, "10.20.0.44", 8443,
            "backend-a.internal", (P.H2,), "cert-a-backend-g1",
        ),
        "ep-a-backend-g2": _endpoint(
            "ep-a-backend-g2", "cluster-a", 2, "10.20.0.44", 8443,
            "backend-a-v2.internal", (P.HTTP_1_1,), "cert-a-backend-g2",
        ),
        "ep-b-backend-g1": _endpoint(
            "ep-b-backend-g1", "cluster-b", 1, "10.20.0.12", 8443,
            "backend-b.internal", (P.H2,), "cert-b-backend-g1",
        ),
        "ep-b-backend-g2": _endpoint(
            "ep-b-backend-g2", "cluster-b", 2, "10.20.0.12", 8443,
            "backend-b-v2.internal", (P.H2,), "cert-b-backend-g2",
        ),
        "ep-c-backend-g1": _endpoint(
            "ep-c-backend-g1", "cluster-c", 1, "10.20.0.44", 8443,
            "backend-c.internal", (P.H2,), "cert-c-backend-g1",
        ),
        "ep-c-backend-g2": _endpoint(
            "ep-c-backend-g2", "cluster-c", 2, "10.20.0.44", 8443,
            "backend-c-v2.internal", (P.HTTP_1_1,), "cert-c-backend-g2",
        ),
        "ep-console-backend-g1": _endpoint(
            "ep-console-backend-g1", "cluster-console", 1, "10.20.0.30", 8443,
            "console-backend.internal", (P.H2,), "cert-console-backend-g1",
        ),
    }

    initial_routes = {
        spec.route_id: _route(
            route_id=spec.route_id,
            version=1,
            config_revision=1,
            sni=spec.sni,
            tenant_id=spec.tenant_id,
            principal=spec.principal,
            cert_id=spec.old_cert_id,
            trust_epoch=1,
            cluster_id=spec.route_id.replace("route", "cluster"),
            endpoint_id=spec.old_endpoint_id,
            backend_protocol=P.H2,
        )
        for spec in (*tenants, console)
    }
    initial = RouteSnapshot(
        revision=1,
        created_at_ms=0,
        routes=initial_routes,
        certificates=certificates,
        trusts=trusts,
        endpoints=endpoints,
        description="baseline generation 1: all affected backends use h2",
    )

    target_routes = dict(initial_routes)
    for spec in tenants:
        target_routes[spec.route_id] = _route(
            route_id=spec.route_id,
            version=2,
            config_revision=2,
            sni=spec.sni,
            tenant_id=spec.tenant_id,
            principal=spec.principal,
            cert_id=spec.new_cert_id,
            trust_epoch=2,
            cluster_id=spec.route_id.replace("route", "cluster"),
            endpoint_id=spec.new_endpoint_id,
            backend_protocol=P.HTTP_1_1 if spec.switches_backend_protocol else P.H2,
        )
    target = RouteSnapshot(
        revision=2,
        created_at_ms=100,
        routes=target_routes,
        certificates=certificates,
        trusts=trusts,
        endpoints=endpoints,
        description="cutover generation 2: certificates, trust, SNI routes and backend protocols move together",
    )

    return World(
        seed=seed,
        limits=limits,
        initial=initial,
        target=target,
        tenants=tenants,
        credentials=credentials,
        console_tenant=console,
    )

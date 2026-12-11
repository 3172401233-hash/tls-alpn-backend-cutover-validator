"""Core domain models for the TLS ALPN cutover validator."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional

from .security import canonical_size, fingerprint


class ProtocolName(str, Enum):
    """Negotiated application protocol / HTTP version."""

    H2 = "h2"
    HTTP_1_1 = "http/1.1"

    @property
    def http_version(self) -> str:
        return "2" if self is ProtocolName.H2 else "1.1"


class ConnectionState(str, Enum):
    HANDSHAKING = "HANDSHAKING"
    READY = "READY"
    DRAINING = "DRAINING"
    CLOSED = "CLOSED"
    FAILED = "FAILED"


class HandshakeMode(str, Enum):
    FULL = "FULL_HANDSHAKE"
    RESUMED = "SESSION_RESUMED"
    FULL_AFTER_SESSION_FENCE = "FULL_AFTER_SESSION_FENCE"
    REJECTED = "REJECTED"


class Disposition(str, Enum):
    SUCCESS = "SUCCESS"
    REBUILT_SUCCESS = "REBUILT_SUCCESS"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


class ErrorCode(str, Enum):
    STALE_CONFIG_REVISION = "STALE_CONFIG_REVISION"
    ROUTE_NOT_FOUND = "ROUTE_NOT_FOUND"
    SNI_CERTIFICATE_MISMATCH = "SNI_CERTIFICATE_MISMATCH"
    ALPN_NO_COMMON_PROTOCOL = "ALPN_NO_COMMON_PROTOCOL"
    TENANT_ROUTE_MISMATCH = "TENANT_ROUTE_MISMATCH"
    PRINCIPAL_NOT_TRUSTED = "PRINCIPAL_NOT_TRUSTED"
    CLIENT_TRUST_GENERATION_MISMATCH = "CLIENT_TRUST_GENERATION_MISMATCH"
    SESSION_MALFORMED = "SESSION_MALFORMED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    SESSION_BINDING_MISMATCH = "SESSION_BINDING_MISMATCH"
    SESSION_TENANT_MISMATCH = "SESSION_TENANT_MISMATCH"
    SESSION_REVOKED = "SESSION_REVOKED"
    CERTIFICATE_GENERATION_MISMATCH = "CERTIFICATE_GENERATION_MISMATCH"
    TRUST_GENERATION_MISMATCH = "TRUST_GENERATION_MISMATCH"
    BACKEND_ALPN_MISMATCH = "BACKEND_ALPN_MISMATCH"
    BACKEND_PROTOCOL_GENERATION_MISMATCH = "BACKEND_PROTOCOL_GENERATION_MISMATCH"
    BACKEND_CERTIFICATE_MISMATCH = "BACKEND_CERTIFICATE_MISMATCH"
    POOL_IDENTITY_MISMATCH = "POOL_IDENTITY_MISMATCH"
    CROSS_TENANT_REUSE = "CROSS_TENANT_REUSE"
    OLD_CONNECTION_NEW_STREAM = "OLD_CONNECTION_NEW_STREAM"
    EDGE_DRAINING = "EDGE_DRAINING"
    HANDSHAKE_FAILED = "HANDSHAKE_FAILED"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"
    CUTOVER_DEADLINE_EXCEEDED = "CUTOVER_DEADLINE_EXCEEDED"
    PROTOCOL_REBUILD_FAILED = "PROTOCOL_REBUILD_FAILED"


def enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


@dataclass(frozen=True)
class ClientCredential:
    tenant_id: str
    principal: str
    cert_id: str
    cert_fingerprint: str
    trust_epoch: int
    valid_from_ms: int = 0
    expires_at_ms: int = 10_000_000_000

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass(frozen=True)
class CertificateIdentity:
    cert_id: str
    generation: int
    subject_sni: str
    subject_alt_names: tuple[str, ...]
    fingerprint: str
    issued_at_ms: int
    expires_at_ms: int
    key_id: str = "ecdsa-p256"

    @staticmethod
    def create(cert_id: str, generation: int, subject_sni: str,
               sans: tuple[str, ...], issued_at_ms: int = 0,
               expires_at_ms: int = 10_000_000_000) -> "CertificateIdentity":
        payload = {
            "cert_id": cert_id,
            "generation": generation,
            "subject_sni": subject_sni,
            "sans": tuple(sorted(sans)),
            "key_id": "ecdsa-p256",
        }
        return CertificateIdentity(
            cert_id=cert_id,
            generation=generation,
            subject_sni=subject_sni,
            subject_alt_names=tuple(sans),
            fingerprint=fingerprint("certificate", payload),
            issued_at_ms=issued_at_ms,
            expires_at_ms=expires_at_ms,
        )

    def matches_sni(self, sni: str) -> bool:
        normalized = normalize_sni(sni)
        names = {normalize_sni(self.subject_sni), *{normalize_sni(x) for x in self.subject_alt_names}}
        return normalized in names

    def valid_at(self, now_ms: int) -> bool:
        return self.issued_at_ms <= now_ms < self.expires_at_ms

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass(frozen=True)
class TrustGeneration:
    trust_id: str
    epoch: int
    authority_fingerprint: str
    trusted_principals: tuple[str, ...]
    trusted_client_cert_fingerprints: tuple[str, ...]
    activated_at_ms: int

    @staticmethod
    def create(trust_id: str, epoch: int, principals: Iterable[str],
              client_cert_fingerprints: Iterable[str], activated_at_ms: int = 0) -> "TrustGeneration":
        principal_tuple = tuple(sorted(principals))
        cert_tuple = tuple(sorted(client_cert_fingerprints))
        authority = fingerprint("trust-authority", {
            "trust_id": trust_id,
            "epoch": epoch,
            "principals": principal_tuple,
            "client_certs": cert_tuple,
        })
        return TrustGeneration(
            trust_id=trust_id,
            epoch=epoch,
            authority_fingerprint=authority,
            trusted_principals=principal_tuple,
            trusted_client_cert_fingerprints=cert_tuple,
            activated_at_ms=activated_at_ms,
        )

    def accepts(self, credential: ClientCredential, now_ms: int) -> bool:
        return (
            credential.trust_epoch == self.epoch
            and credential.principal in self.trusted_principals
            and credential.cert_fingerprint in self.trusted_client_cert_fingerprints
            and credential.valid_from_ms <= now_ms < credential.expires_at_ms
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass
class BackendEndpoint:
    endpoint_id: str
    cluster_id: str
    generation: int
    host: str
    port: int
    upstream_sni: str
    supported_protocols: tuple[ProtocolName, ...]
    certificate: CertificateIdentity
    healthy: bool = True
    handshake_faults: int = 0
    fault_code: ErrorCode = ErrorCode.HANDSHAKE_FAILED

    def negotiate_alpn(self, offers: tuple[ProtocolName, ...]) -> Optional[ProtocolName]:
        for offered in offers:
            if offered in self.supported_protocols:
                return offered
        return None

    def address_key(self) -> tuple[str, int]:
        return self.host.lower().rstrip(".") + "." if False else (self.host, self.port)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "cluster_id": self.cluster_id,
            "generation": self.generation,
            "host": self.host,
            "port": self.port,
            "upstream_sni": self.upstream_sni,
            "supported_protocols": [p.value for p in self.supported_protocols],
            "certificate": self.certificate.to_dict(),
            "healthy": self.healthy,
            "handshake_faults": self.handshake_faults,
        }

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass(frozen=True)
class Route:
    route_id: str
    route_version: int
    sni_pattern: str
    tenant_id: str
    allowed_principals: tuple[str, ...]
    listener_id: str
    frontend_protocols: tuple[ProtocolName, ...]
    certificate_id: str
    trust_epoch: int
    config_revision: int
    backend_cluster_id: str
    endpoint_id: str
    backend_protocol: ProtocolName
    upstream_alpn_offers: tuple[ProtocolName, ...]
    http_version: str
    active: bool = True

    def matches_sni(self, sni: str) -> bool:
        return route_pattern_matches(self.sni_pattern, normalize_sni(sni))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass
class RouteSnapshot:
    revision: int
    created_at_ms: int
    routes: dict[str, Route]
    certificates: dict[str, CertificateIdentity]
    trusts: dict[int, TrustGeneration]
    endpoints: dict[str, BackendEndpoint]
    description: str = ""

    def route_for_sni(self, sni: str) -> Optional[Route]:
        normalized = normalize_sni(sni)
        matches = [route for route in self.routes.values() if route.active and route.matches_sni(normalized)]
        if not matches:
            return None
        return sorted(
            matches,
            key=lambda route: (
                route.sni_pattern.count("*"),
                -len(route.sni_pattern),
                route.route_id,
            ),
        )[0]

    def certificate(self, route: Route) -> CertificateIdentity:
        return self.certificates[route.certificate_id]

    def trust(self, route: Route) -> TrustGeneration:
        return self.trusts[route.trust_epoch]

    def endpoint(self, route: Route) -> BackendEndpoint:
        return self.endpoints[route.endpoint_id]

    def binding_fingerprint(self, route: Route, front_protocol: ProtocolName,
                            principal: str) -> str:
        cert = self.certificate(route)
        trust = self.trust(route)
        endpoint = self.endpoint(route)
        return fingerprint("complete-connection-binding", {
            "config_revision": route.config_revision,
            "route_id": route.route_id,
            "route_version": route.route_version,
            "sni": route.sni_pattern,
            "tenant_id": route.tenant_id,
            "principal": principal,
            "front_protocol": front_protocol.value,
            "certificate_id": cert.cert_id,
            "certificate_fingerprint": cert.fingerprint,
            "trust_epoch": trust.epoch,
            "trust_authority": trust.authority_fingerprint,
            "backend_cluster_id": route.backend_cluster_id,
            "endpoint_id": endpoint.endpoint_id,
            "backend_generation": endpoint.generation,
            "backend_protocol": route.backend_protocol.value,
            "upstream_alpn": tuple(p.value for p in route.upstream_alpn_offers),
            "http_version": route.http_version,
        })

    def to_dict(self) -> dict[str, Any]:
        return {
            "revision": self.revision,
            "created_at_ms": self.created_at_ms,
            "description": self.description,
            "routes": {key: route.to_dict() for key, route in self.routes.items()},
            "certificates": {key: cert.to_dict() for key, cert in self.certificates.items()},
            "trusts": {str(key): trust.to_dict() for key, trust in self.trusts.items()},
            "endpoints": {key: endpoint.to_dict() for key, endpoint in self.endpoints.items()},
        }


@dataclass
class ClientHello:
    client_id: str
    sni: str
    alpn_offers: tuple[ProtocolName, ...]
    credential: ClientCredential
    session_id: Optional[str] = None
    ticket: Optional[str] = None
    at_ms: int = 0


@dataclass
class HandshakeResult:
    accepted: bool
    mode: HandshakeMode
    connection: Optional["EdgeConnection"] = None
    error_code: Optional[ErrorCode] = None
    reason: str = ""
    selected_alpn: Optional[ProtocolName] = None
    session_id: Optional[str] = None
    session_ticket: Optional[str] = None
    fence_code: Optional[ErrorCode] = None
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "mode": self.mode.value,
            "connection_id": self.connection.connection_id if self.connection else None,
            "error_code": self.error_code.value if self.error_code else None,
            "reason": self.reason,
            "selected_alpn": self.selected_alpn.value if self.selected_alpn else None,
            "session_id": self.session_id,
            "session_ticket": self.session_ticket,
            "fence_code": self.fence_code.value if self.fence_code else None,
            "events": self.events,
        }


@dataclass
class EdgeConnection:
    connection_id: str
    node_id: str
    incarnation: int
    tenant_id: str
    principal: str
    sni: str
    front_protocol: ProtocolName
    certificate_id: str
    cert_fingerprint: str
    trust_epoch: int
    config_revision: int
    route_id: str
    route_version: int
    binding_fingerprint: str
    session_id: Optional[str]
    state: ConnectionState
    created_at_ms: int
    last_used_ms: int
    active_streams: int = 0
    total_streams: int = 0
    max_concurrent_streams: int = 128
    close_reason: Optional[str] = None

    def can_accept_new_stream(self, now_ms: int) -> bool:
        return (
            self.state is ConnectionState.READY
            and self.active_streams < self.max_concurrent_streams
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["front_protocol"] = self.front_protocol.value
        data["state"] = self.state.value
        return data

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass(frozen=True)
class PoolIdentity:
    node_id: str
    tenant_id: str
    principal: str
    sni: str
    route_id: str
    route_version: int
    config_revision: int
    certificate_id: str
    cert_fingerprint: str
    trust_epoch: int
    front_protocol: ProtocolName
    backend_cluster_id: str
    endpoint_id: str
    host: str
    port: int
    upstream_sni: str
    backend_generation: int
    backend_protocol: ProtocolName
    upstream_alpn: ProtocolName
    backend_certificate_id: str
    backend_cert_fingerprint: str

    def key(self) -> str:
        return "|".join([
            self.node_id, self.tenant_id, self.principal, normalize_sni(self.sni),
            self.route_id, str(self.route_version), str(self.config_revision),
            self.certificate_id, self.cert_fingerprint, str(self.trust_epoch),
            self.front_protocol.value, self.backend_cluster_id, self.endpoint_id,
            self.host.lower(), str(self.port), normalize_sni(self.upstream_sni),
            str(self.backend_generation), self.backend_protocol.value,
            self.upstream_alpn.value, self.backend_certificate_id,
            self.backend_cert_fingerprint,
        ])

    def address_only_key(self) -> tuple[str, int]:
        return (self.host.lower(), self.port)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key(),
            "address_only_key": list(self.address_only_key()),
            **asdict(self),
            "front_protocol": self.front_protocol.value,
            "backend_protocol": self.backend_protocol.value,
            "upstream_alpn": self.upstream_alpn.value,
        }


@dataclass
class PoolConnection:
    connection_id: str
    identity: PoolIdentity
    state: ConnectionState
    negotiated_alpn: ProtocolName
    observed_backend_cert_fingerprint: str
    created_at_ms: int
    negotiated_at_ms: int
    last_used_ms: int
    incarnation: int = 1
    active_streams: int = 0
    total_streams: int = 0
    max_streams: int = 100
    handshake_attempts: int = 1
    protocol_rebuilds: int = 0
    close_reason: Optional[str] = None

    def can_accept_stream(self) -> bool:
        return self.state is ConnectionState.READY and self.active_streams < self.max_streams

    def to_dict(self) -> dict[str, Any]:
        return {
            "connection_id": self.connection_id,
            "identity": self.identity.to_dict(),
            "state": self.state.value,
            "negotiated_alpn": self.negotiated_alpn.value,
            "observed_backend_cert_fingerprint": self.observed_backend_cert_fingerprint,
            "created_at_ms": self.created_at_ms,
            "negotiated_at_ms": self.negotiated_at_ms,
            "last_used_ms": self.last_used_ms,
            "incarnation": self.incarnation,
            "active_streams": self.active_streams,
            "total_streams": self.total_streams,
            "max_streams": self.max_streams,
            "handshake_attempts": self.handshake_attempts,
            "protocol_rebuilds": self.protocol_rebuilds,
            "close_reason": self.close_reason,
        }

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass
class HandshakeWaiter:
    waiter_id: str
    node_id: str
    request_id: str
    identity_key: str
    kind: str
    created_at_ms: int
    deadline_ms: int
    status: str = "WAITING"
    resolved_at_ms: Optional[int] = None
    error_code: Optional[ErrorCode] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass
class BackendProtocolState:
    endpoint_id: str
    generation: int
    protocol: ProtocolName
    observed_alpn: ProtocolName
    capability_fingerprint: str
    published_at_ms: int
    status: str = "ACTIVE"
    use_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["protocol"] = self.protocol.value
        data["observed_alpn"] = self.observed_alpn.value
        return data

    def size_bytes(self) -> int:
        return canonical_size(self.to_dict())


@dataclass
class Request:
    request_id: str
    client_id: str
    tenant_id: str
    principal: str
    sni: str
    path: str
    at_ms: int
    edge_connection_id: Optional[str] = None
    stream_id: int = 1
    payload_nonce: str = ""
    front_protocol: Optional[ProtocolName] = None
    force_protocol_failure: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["front_protocol"] = self.front_protocol.value if self.front_protocol else None
        return data


@dataclass
class Response:
    request_id: str
    ok: bool
    status_code: int
    disposition: Disposition
    tenant_id: str
    principal: str
    sni: str
    edge_connection_id: Optional[str]
    pool_connection_id: Optional[str]
    route_id: Optional[str]
    route_version: Optional[int]
    config_revision: Optional[int]
    front_protocol: Optional[ProtocolName]
    backend_protocol: Optional[ProtocolName]
    backend_generation: Optional[int]
    certificate_fingerprint: Optional[str]
    trust_epoch: Optional[int]
    binding_fingerprint: Optional[str]
    attempt: int = 1
    rebuild_count: int = 0
    error_code: Optional[ErrorCode] = None
    reason: str = ""
    backend_echo: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    delivered_wrong_protocol: bool = False
    cross_tenant_mix: bool = False
    node_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "ok": self.ok,
            "status_code": self.status_code,
            "disposition": self.disposition.value,
            "node_id": self.node_id,
            "tenant_id": self.tenant_id,
            "principal": self.principal,
            "sni": self.sni,
            "edge_connection_id": self.edge_connection_id,
            "pool_connection_id": self.pool_connection_id,
            "route_id": self.route_id,
            "route_version": self.route_version,
            "config_revision": self.config_revision,
            "front_protocol": self.front_protocol.value if self.front_protocol else None,
            "backend_protocol": self.backend_protocol.value if self.backend_protocol else None,
            "backend_generation": self.backend_generation,
            "certificate_fingerprint": self.certificate_fingerprint,
            "trust_epoch": self.trust_epoch,
            "binding_fingerprint": self.binding_fingerprint,
            "attempt": self.attempt,
            "rebuild_count": self.rebuild_count,
            "error_code": self.error_code.value if self.error_code else None,
            "reason": self.reason,
            "backend_echo": self.backend_echo,
            "events": self.events,
            "delivered_wrong_protocol": self.delivered_wrong_protocol,
            "cross_tenant_mix": self.cross_tenant_mix,
        }


def normalize_sni(sni: str) -> str:
    """Canonicalize SNI using the same rules a router should use."""
    value = (sni or "").strip().lower()
    if value.endswith("."):
        value = value[:-1]
    try:
        value = value.encode("ascii").decode("idna")
    except UnicodeError:
        pass
    return value


def route_pattern_matches(pattern: str, sni: str) -> bool:
    pattern = normalize_sni(pattern)
    sni = normalize_sni(sni)
    if pattern == sni:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.test"
        return sni.endswith(suffix) and "." not in sni[: -len(suffix)]
    return False

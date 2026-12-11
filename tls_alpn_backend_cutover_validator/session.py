"""Bounded TLS session records and HMAC-bound resumption decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .bounded import BoundedMap, MemoryLimits
from .models import (
    ClientHello,
    ErrorCode,
    ProtocolName,
    Route,
    RouteSnapshot,
)
from .security import DEFAULT_TICKET_SECRET, mint_signed_token, verify_signed_token


@dataclass
class TlsSessionRecord:
    session_id: str
    tenant_id: str
    principal: str
    sni: str
    front_protocol: ProtocolName
    certificate_id: str
    cert_fingerprint: str
    trust_epoch: int
    route_id: str
    route_version: int
    config_revision: int
    binding_fingerprint: str
    ticket_body: dict[str, Any]
    issued_at_ms: int
    expires_at_ms: int
    resumption_count: int = 0
    revoked: bool = False
    revocation_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "tenant_id": self.tenant_id,
            "principal": self.principal,
            "sni": self.sni,
            "front_protocol": self.front_protocol.value,
            "certificate_id": self.certificate_id,
            "cert_fingerprint": self.cert_fingerprint,
            "trust_epoch": self.trust_epoch,
            "route_id": self.route_id,
            "route_version": self.route_version,
            "config_revision": self.config_revision,
            "binding_fingerprint": self.binding_fingerprint,
            "issued_at_ms": self.issued_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "resumption_count": self.resumption_count,
            "revoked": self.revoked,
            "revocation_reason": self.revocation_reason,
        }

    def size_bytes(self) -> int:
        from .security import canonical_size
        return canonical_size(self.to_dict())


@dataclass
class ResumeDecision:
    resumed: bool
    code: Optional[ErrorCode] = None
    reason: str = ""
    record: Optional[TlsSessionRecord] = None


class TlsSessionStore:
    def __init__(self, limits: MemoryLimits, *, secret: bytes = DEFAULT_TICKET_SECRET,
                 ticket_ttl_ms: int = 3_600_000) -> None:
        self.limits = limits
        self.secret = secret
        self.ticket_ttl_ms = ticket_ttl_ms
        self.records = BoundedMap[str, TlsSessionRecord](
            "tls-sessions",
            limits.max_tls_sessions,
            limits.max_tls_session_bytes,
            eviction="lru",
            size_fn=TlsSessionRecord.size_bytes,
        )
        self.issued = 0
        self.resumed = 0
        self.fenced = 0
        self.cross_tenant_rejections = 0
        self.revoked = 0

    def issue(
        self,
        *,
        session_id: str,
        hello: ClientHello,
        route: Route,
        snapshot: RouteSnapshot,
        selected_alpn: ProtocolName,
        now_ms: int,
        binding_fingerprint: Optional[str] = None,
    ) -> tuple[TlsSessionRecord, str]:
        binding = binding_fingerprint or snapshot.binding_fingerprint(
            route, selected_alpn, hello.credential.principal
        )
        expires_at = now_ms + self.ticket_ttl_ms
        body = {
            "session_id": session_id,
            "tenant_id": hello.credential.tenant_id,
            "principal": hello.credential.principal,
            "sni": hello.sni,
            "front_protocol": selected_alpn.value,
            "certificate_id": route.certificate_id,
            "cert_fingerprint": snapshot.certificate(route).fingerprint,
            "trust_epoch": route.trust_epoch,
            "route_id": route.route_id,
            "route_version": route.route_version,
            "config_revision": route.config_revision,
            "binding_fingerprint": binding,
            "issued_at_ms": now_ms,
            "expires_at_ms": expires_at,
        }
        ticket = mint_signed_token("tls-session", body, secret=self.secret)
        record = TlsSessionRecord(
            session_id=session_id,
            tenant_id=body["tenant_id"],
            principal=body["principal"],
            sni=body["sni"],
            front_protocol=selected_alpn,
            certificate_id=body["certificate_id"],
            cert_fingerprint=body["cert_fingerprint"],
            trust_epoch=body["trust_epoch"],
            route_id=body["route_id"],
            route_version=body["route_version"],
            config_revision=body["config_revision"],
            binding_fingerprint=binding,
            ticket_body=body,
            issued_at_ms=now_ms,
            expires_at_ms=expires_at,
        )
        self.records.set(session_id, record, record.size_bytes())
        self.issued += 1
        return record, ticket

    def try_resume(
        self,
        hello: ClientHello,
        route: Route,
        snapshot: RouteSnapshot,
        selected_alpn: ProtocolName,
        now_ms: int,
    ) -> ResumeDecision:
        if not hello.ticket and not hello.session_id:
            return ResumeDecision(False)

        body: Optional[dict[str, Any]] = None
        if hello.ticket:
            try:
                body = verify_signed_token(
                    hello.ticket, purpose="tls-session", secret=self.secret, now_ms=now_ms
                )
            except ValueError as exc:
                code = ErrorCode.SESSION_EXPIRED if "expired" in str(exc) else ErrorCode.SESSION_MALFORMED
                self.fenced += 1
                return ResumeDecision(False, code, str(exc))
            session_id = body["session_id"]
        else:
            session_id = hello.session_id or ""

        record = self.records.get(session_id)
        if record is None:
            self.fenced += 1
            return ResumeDecision(
                False, ErrorCode.SESSION_MALFORMED, f"unknown session {session_id}"
            )

        if record.revoked:
            self.fenced += 1
            return ResumeDecision(
                False, ErrorCode.SESSION_REVOKED,
                record.revocation_reason or "session generation revoked", record,
            )
        if record.expires_at_ms < now_ms:
            self.fenced += 1
            return ResumeDecision(False, ErrorCode.SESSION_EXPIRED, "session expired", record)

        if (
            record.tenant_id != hello.credential.tenant_id
            or record.principal != hello.credential.principal
        ):
            self.cross_tenant_rejections += 1
            self.fenced += 1
            return ResumeDecision(
                False,
                ErrorCode.SESSION_TENANT_MISMATCH,
                f"session belongs to {record.tenant_id}/{record.principal}; "
                f"handshake presents {hello.credential.tenant_id}/{hello.credential.principal}",
                record,
            )

        current_binding = snapshot.binding_fingerprint(
            route, selected_alpn, hello.credential.principal
        )
        if record.binding_fingerprint != current_binding:
            self.fenced += 1
            return ResumeDecision(
                False,
                ErrorCode.SESSION_BINDING_MISMATCH,
                "session is bound to a different frontend certificate/trust/route/backend generation",
                record,
            )

        if record.front_protocol is not selected_alpn:
            self.fenced += 1
            return ResumeDecision(
                False,
                ErrorCode.SESSION_BINDING_MISMATCH,
                "negotiated ALPN differs from the immutable session protocol",
                record,
            )

        record.resumption_count += 1
        self.resumed += 1
        return ResumeDecision(True, record=record)

    def revoke_route_generations(self, route_ids: set[str], *,
                                 before_route_version: Optional[int] = None,
                                 reason: str = "route cutover") -> int:
        count = 0
        for session_id in self.records.keys():
            record = self.records.get(session_id)
            if record is None or record.revoked:
                continue
            if record.route_id not in route_ids:
                continue
            if before_route_version is not None and record.route_version >= before_route_version:
                continue
            record.revoked = True
            record.revocation_reason = reason
            count += 1
        self.revoked += count
        return count

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "name": "tls_sessions",
            **self.records.watermark_dict(),
            "issued": self.issued,
            "resumed": self.resumed,
            "fenced": self.fenced,
            "cross_tenant_rejections": self.cross_tenant_rejections,
            "revoked": self.revoked,
        }

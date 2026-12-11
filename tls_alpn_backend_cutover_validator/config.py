"""Monotonic atomic route configuration and cutover snapshot validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .bounded import BoundedRing
from .models import ErrorCode, ProtocolName, RouteSnapshot, normalize_sni


class StaleConfigError(RuntimeError):
    def __init__(self, revision: int, current_revision: int) -> None:
        self.revision = revision
        self.current_revision = current_revision
        super().__init__(
            f"stale configuration revision {revision} ignored; current is {current_revision}"
        )


class InvalidSnapshotError(ValueError):
    pass


@dataclass
class ConfigEvent:
    event_id: str
    at_ms: int
    source: str
    snapshot: RouteSnapshot
    accepted: bool = False
    error_code: Optional[ErrorCode] = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "at_ms": self.at_ms,
            "source": self.source,
            "revision": self.snapshot.revision,
            "description": self.snapshot.description,
            "accepted": self.accepted,
            "error_code": self.error_code.value if self.error_code else None,
            "detail": self.detail,
        }


def validate_snapshot(snapshot: RouteSnapshot) -> list[str]:
    """Validate the complete coherent tuple needed by one cutover generation."""
    errors: list[str] = []
    if snapshot.revision <= 0:
        errors.append("snapshot revision must be positive")
    if not snapshot.routes:
        errors.append("snapshot has no routes")

    for route_id, route in snapshot.routes.items():
        prefix = f"route {route_id}"
        if route.route_id != route_id:
            errors.append(f"{prefix}: dictionary key does not match route id")
        if route.certificate_id not in snapshot.certificates:
            errors.append(f"{prefix}: missing certificate {route.certificate_id}")
        if route.trust_epoch not in snapshot.trusts:
            errors.append(f"{prefix}: missing trust generation {route.trust_epoch}")
        if route.endpoint_id not in snapshot.endpoints:
            errors.append(f"{prefix}: missing endpoint {route.endpoint_id}")
        if not route.frontend_protocols:
            errors.append(f"{prefix}: empty frontend ALPN set")
        if not route.upstream_alpn_offers:
            errors.append(f"{prefix}: empty upstream ALPN set")
        if route.backend_protocol not in route.upstream_alpn_offers:
            errors.append(f"{prefix}: backend protocol is not the first upstream ALPN offer")
        if route.http_version != route.backend_protocol.http_version:
            errors.append(f"{prefix}: HTTP version does not match backend ALPN protocol")

        cert = snapshot.certificates.get(route.certificate_id)
        if cert is not None and not cert.matches_sni(route.sni_pattern):
            errors.append(f"{prefix}: certificate {cert.cert_id} does not cover {route.sni_pattern}")

        endpoint = snapshot.endpoints.get(route.endpoint_id)
        if endpoint is not None:
            if route.backend_protocol not in endpoint.supported_protocols:
                errors.append(
                    f"{prefix}: endpoint {endpoint.endpoint_id} does not support "
                    f"{route.backend_protocol.value}"
                )
            if endpoint.generation != route.route_version and endpoint.generation != route.config_revision:
                # Endpoint generation is independently monotonic but must identify
                # the same cutover generation in canonical worlds.
                errors.append(
                    f"{prefix}: endpoint generation {endpoint.generation} is not pinned "
                    f"to route version {route.route_version}"
                )

        trust = snapshot.trusts.get(route.trust_epoch)
        if trust is not None and trust.epoch != route.trust_epoch:
            errors.append(f"{prefix}: trust epoch key/value mismatch")

    seen_sni: dict[str, str] = {}
    for route in snapshot.routes.values():
        key = normalize_sni(route.sni_pattern)
        if key in seen_sni and seen_sni[key] != route.route_id:
            errors.append(f"duplicate exact SNI route {key}: {seen_sni[key]} vs {route.route_id}")
        seen_sni[key] = route.route_id
    return errors


class MonotonicConfigStore:
    """Atomically publishes only strictly newer complete snapshots."""

    def __init__(self, initial: RouteSnapshot, *, event_ring_size: int = 256) -> None:
        errors = validate_snapshot(initial)
        if errors:
            raise InvalidSnapshotError("; ".join(errors))
        self._current = initial
        self.applied_revisions: list[int] = [initial.revision]
        self.rejected_revisions: list[int] = []
        self.events = BoundedRing[ConfigEvent](event_ring_size)

    @property
    def current(self) -> RouteSnapshot:
        return self._current

    @property
    def revision(self) -> int:
        return self._current.revision

    def publish(self, snapshot: RouteSnapshot, *, source: str = "controller",
                event_id: Optional[str] = None, at_ms: int = 0) -> ConfigEvent:
        event = ConfigEvent(
            event_id=event_id or f"cfg-{snapshot.revision}-{at_ms}",
            at_ms=at_ms,
            source=source,
            snapshot=snapshot,
        )
        if snapshot.revision <= self._current.revision:
            event.accepted = False
            event.error_code = ErrorCode.STALE_CONFIG_REVISION
            event.detail = (
                f"revision {snapshot.revision} <= current {self._current.revision}; "
                "delayed or out-of-order configuration fenced"
            )
            self.rejected_revisions.append(snapshot.revision)
            self.events.append(event)
            return event

        errors = validate_snapshot(snapshot)
        if errors:
            event.accepted = False
            event.error_code = ErrorCode.INVALID_SNAPSHOT if hasattr(ErrorCode, "INVALID_SNAPSHOT") else None
            event.detail = "; ".join(errors)
            self.events.append(event)
            raise InvalidSnapshotError(event.detail)

        self._current = snapshot
        self.applied_revisions.append(snapshot.revision)
        event.accepted = True
        event.detail = "atomic snapshot published"
        self.events.append(event)
        return event

    def recent_events(self) -> list[dict]:
        return [event.to_dict() for event in self.events.list()]

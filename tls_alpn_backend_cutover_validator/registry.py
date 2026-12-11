"""Bounded handshake waiting board and backend protocol generation state."""

from __future__ import annotations

from typing import Any, Optional

from .bounded import BoundedMap, MemoryLimits
from .models import BackendProtocolState, ErrorCode, ProtocolName


class HandshakeBoard:
    """Tracks in-progress/waiting handshakes under hard memory caps."""

    def __init__(self, limits: MemoryLimits) -> None:
        self.limits = limits
        self.waiters = BoundedMap[str, Any](
            "handshake-waiters",
            limits.max_handshake_waiters,
            limits.max_handshake_bytes,
            eviction="reject",
            size_fn=lambda waiter: waiter.size_bytes(),
        )
        self.started = 0
        self.completed = 0
        self.failed = 0

    def begin(self, waiter: Any) -> Any:
        self.waiters.set(waiter.waiter_id, waiter, waiter.size_bytes())
        self.started += 1
        return waiter

    def resolve(self, waiter_id: str, *, error_code: Optional[ErrorCode] = None,
                now_ms: int = 0) -> Optional[Any]:
        waiter = self.waiters.get(waiter_id)
        if waiter is None:
            return None
        waiter.status = "FAILED" if error_code else "COMPLETED"
        waiter.resolved_at_ms = now_ms
        waiter.error_code = error_code
        if error_code:
            self.failed += 1
        else:
            self.completed += 1
        return waiter

    def remove(self, waiter_id: str) -> None:
        self.waiters.pop(waiter_id)

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "name": "handshake_waiters",
            **self.waiters.watermark_dict(),
            "started": self.started,
            "completed": self.completed,
            "failed": self.failed,
        }


class BackendProtocolRegistry:
    """Bounded authoritative observed protocol state per endpoint generation."""

    def __init__(self, limits: MemoryLimits) -> None:
        self.limits = limits
        self.states = BoundedMap[str, BackendProtocolState](
            "backend-protocol-states",
            limits.max_backend_states,
            limits.max_backend_bytes,
            eviction="lru",
            size_fn=BackendProtocolState.size_bytes,
        )
        self.published = 0
        self.superseded = 0

    @staticmethod
    def key(endpoint_id: str, generation: int) -> str:
        return f"{endpoint_id}:g{generation}"

    def publish(self, endpoint: Any, selected_alpn: ProtocolName, now_ms: int) -> BackendProtocolState:
        from .security import fingerprint

        key = self.key(endpoint.endpoint_id, endpoint.generation)
        state = BackendProtocolState(
            endpoint_id=endpoint.endpoint_id,
            generation=endpoint.generation,
            protocol=selected_alpn,
            observed_alpn=selected_alpn,
            capability_fingerprint=fingerprint("backend-protocol-capability", {
                "endpoint_id": endpoint.endpoint_id,
                "generation": endpoint.generation,
                "supported": [p.value for p in endpoint.supported_protocols],
                "selected": selected_alpn.value,
            }),
            published_at_ms=now_ms,
            status="ACTIVE",
        )
        self.states.set(key, state, state.size_bytes())
        self.published += 1
        return state

    def get(self, endpoint_id: str, generation: int) -> Optional[BackendProtocolState]:
        return self.states.get(self.key(endpoint_id, generation))

    def supersede_endpoint(self, endpoint_id: str) -> int:
        count = 0
        prefix = f"{endpoint_id}:g"
        for key in self.states.keys():
            if not key.startswith(prefix):
                continue
            state = self.states.get(key)
            if state is not None and state.status == "ACTIVE":
                state.status = "SUPERSEDED"
                count += 1
        self.superseded += count
        return count

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "name": "backend_protocol_states",
            **self.states.watermark_dict(),
            "published": self.published,
            "superseded": self.superseded,
        }

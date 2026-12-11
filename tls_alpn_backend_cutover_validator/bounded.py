"""Hard bounded containers used by every long-lived validator state.

Every container enforces both an item count and an encoded byte budget.  LRU
maps may evict cold records; rejecting containers fail closed with
:class:`CapacityExceeded` instead of growing without bound.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Generic, Iterable, Iterator, Optional, Tuple, TypeVar

from .security import canonical_size

K = TypeVar("K")
V = TypeVar("V")


class CapacityExceeded(RuntimeError):
    """Raised when a bounded structure cannot admit a record."""

    def __init__(self, kind: str, max_entries: int, max_bytes: int,
                 current_entries: int, current_bytes: int,
                 requested_bytes: int) -> None:
        self.kind = kind
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.current_entries = current_entries
        self.current_bytes = current_bytes
        self.requested_bytes = requested_bytes
        super().__init__(
            f"{kind} capacity exceeded: entries={current_entries}/{max_entries}, "
            f"bytes={current_bytes + requested_bytes}/{max_bytes}"
        )


class ValueTooLarge(CapacityExceeded):
    """A single value is larger than the byte limit."""


@dataclass
class MemoryLimits:
    """Explicit ceilings for the four memory classes called out by the task."""

    max_tls_sessions: int = 256
    max_tls_session_bytes: int = 262_144
    max_pool_connections: int = 128
    max_pool_bytes: int = 524_288
    max_handshake_waiters: int = 256
    max_handshake_bytes: int = 131_072
    max_backend_states: int = 64
    max_backend_bytes: int = 65_536
    max_edge_connections: int = 256
    max_edge_bytes: int = 262_144
    max_event_records: int = 512

    def as_dict(self) -> dict[str, int]:
        return {key: value for key, value in self.__dict__.items()}


@dataclass
class Watermark:
    name: str
    max_entries: int
    max_bytes: int
    entries: int = 0
    bytes: int = 0
    high_water_entries: int = 0
    high_water_bytes: int = 0
    evictions: int = 0
    rejections: int = 0

    def observe(self) -> None:
        self.high_water_entries = max(self.high_water_entries, self.entries)
        self.high_water_bytes = max(self.high_water_bytes, self.bytes)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": self.entries,
            "bytes": self.bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "high_water_entries": self.high_water_entries,
            "high_water_bytes": self.high_water_bytes,
            "evictions": self.evictions,
            "rejections": self.rejections,
            "entry_utilization": round(self.entries / max(1, self.max_entries), 6),
            "byte_utilization": round(self.bytes / max(1, self.max_bytes), 6),
        }


class BoundedMap(Generic[K, V]):
    """Ordered map with count/byte caps and optional LRU eviction."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        *,
        eviction: str = "lru",
        size_fn: Optional[Callable[[V], int]] = None,
    ) -> None:
        if max_entries < 1 or max_bytes < 1:
            raise ValueError("bounded map limits must be positive")
        if eviction not in {"lru", "reject"}:
            raise ValueError(f"unknown eviction policy: {eviction}")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.eviction = eviction
        self._size_fn = size_fn or canonical_size
        self._items: "OrderedDict[K, Tuple[V, int]]" = OrderedDict()
        self.watermark = Watermark(name, max_entries, max_bytes)

    def _value_size(self, value: V, explicit_size: Optional[int]) -> int:
        size = self._size_fn(value) if explicit_size is None else explicit_size
        return max(1, int(size))

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, key: K) -> bool:
        return key in self._items

    def __iter__(self) -> Iterator[K]:
        return iter(self._items)

    def get(self, key: K, default: Optional[V] = None) -> Optional[V]:
        record = self._items.get(key)
        if record is None:
            return default
        if self.eviction == "lru":
            self._items.move_to_end(key)
        return record[0]

    def get_record(self, key: K) -> Optional[Tuple[V, int]]:
        return self._items.get(key)

    def keys(self) -> Iterable[K]:
        return list(self._items.keys())

    def values(self) -> list[V]:
        return [value for value, _ in self._items.values()]

    def items(self) -> list[Tuple[K, V]]:
        return [(key, value) for key, (value, _) in self._items.items()]

    def set(
        self,
        key: K,
        value: V,
        size_bytes: Optional[int] = None,
        *,
        on_evict: Optional[Callable[[K, V], None]] = None,
    ) -> None:
        requested = self._value_size(value, size_bytes)
        if requested > self.max_bytes:
            self.watermark.rejections += 1
            raise ValueTooLarge(
                self.name, self.max_entries, self.max_bytes,
                len(self._items), self.watermark.bytes, requested,
            )

        old_size = 0
        if key in self._items:
            old_value, old_size = self._items.pop(key)
            self.watermark.bytes -= old_size
            if on_evict is not None and old_value is not value:
                # Replacement is not an eviction; callers needing cleanup can
                # compare values before replacement.  Kept simple here.
                pass

        self._items[key] = (value, requested)
        self._items.move_to_end(key)
        self.watermark.entries = len(self._items)
        self.watermark.bytes += requested

        while (
            len(self._items) > self.max_entries
            or self.watermark.bytes > self.max_bytes
        ):
            if self.eviction == "reject" and key not in self._items:
                break
            if self.eviction == "reject":
                # The newly inserted record would require evicting something;
                # fail closed and roll the insertion back.
                self._items.pop(key, None)
                self.watermark.bytes -= requested
                self.watermark.entries = len(self._items)
                self.watermark.rejections += 1
                raise CapacityExceeded(
                    self.name, self.max_entries, self.max_bytes,
                    len(self._items), self.watermark.bytes, requested,
                )
            oldest_key, (oldest_value, oldest_size) = self._items.popitem(last=False)
            self.watermark.bytes -= oldest_size
            self.watermark.evictions += 1
            if on_evict is not None:
                on_evict(oldest_key, oldest_value)

        self.watermark.entries = len(self._items)
        self.watermark.observe()

    def pop(self, key: K) -> Optional[V]:
        record = self._items.pop(key, None)
        if record is None:
            return None
        value, size = record
        self.watermark.bytes -= size
        self.watermark.entries = len(self._items)
        return value

    def clear(self) -> None:
        self._items.clear()
        self.watermark.entries = 0
        self.watermark.bytes = 0

    def watermark_dict(self) -> dict[str, Any]:
        return self.watermark.as_dict()


class BoundedQueue(Generic[V]):
    """FIFO queue with hard item and byte limits."""

    def __init__(self, name: str, max_items: int, max_bytes: int,
                 *, size_fn: Optional[Callable[[V], int]] = None) -> None:
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._size_fn = size_fn or canonical_size
        self._queue: Deque[Tuple[V, int]] = deque()
        self.bytes = 0
        self.high_water_items = 0
        self.high_water_bytes = 0
        self.rejections = 0

    def __len__(self) -> int:
        return len(self._queue)

    def enqueue(self, item: V, size_bytes: Optional[int] = None) -> None:
        size = max(1, int(self._size_fn(item) if size_bytes is None else size_bytes))
        if size > self.max_bytes:
            self.rejections += 1
            raise ValueTooLarge(
                self.name, self.max_items, self.max_bytes,
                len(self._queue), self.bytes, size,
            )
        if len(self._queue) >= self.max_items or self.bytes + size > self.max_bytes:
            self.rejections += 1
            raise CapacityExceeded(
                self.name, self.max_items, self.max_bytes,
                len(self._queue), self.bytes, size,
            )
        self._queue.append((item, size))
        self.bytes += size
        self.high_water_items = max(self.high_water_items, len(self._queue))
        self.high_water_bytes = max(self.high_water_bytes, self.bytes)

    def dequeue(self) -> Optional[V]:
        if not self._queue:
            return None
        item, size = self._queue.popleft()
        self.bytes -= size
        return item

    def peek(self) -> Optional[V]:
        if not self._queue:
            return None
        return self._queue[0][0]

    def watermark_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._queue),
            "bytes": self.bytes,
            "max_entries": self.max_items,
            "max_bytes": self.max_bytes,
            "high_water_entries": self.high_water_items,
            "high_water_bytes": self.high_water_bytes,
            "rejections": self.rejections,
        }


class BoundedRing(Generic[V]):
    """Lossy diagnostic ring; unlike business state it may drop oldest events."""

    def __init__(self, max_items: int = 512) -> None:
        self._ring: Deque[V] = deque(maxlen=max_items)
        self.dropped = 0

    def append(self, item: V) -> None:
        if len(self._ring) == self._ring.maxlen:
            self.dropped += 1
        self._ring.append(item)

    def __iter__(self) -> Iterator[V]:
        return iter(self._ring)

    def __len__(self) -> int:
        return len(self._ring)

    def list(self) -> list[V]:
        return list(self._ring)

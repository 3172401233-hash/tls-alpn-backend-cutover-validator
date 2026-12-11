import unittest

from tls_alpn_backend_cutover_validator.bounded import (
    BoundedMap,
    BoundedQueue,
    CapacityExceeded,
    MemoryLimits,
)


class BoundedContainerTests(unittest.TestCase):
    def test_lru_map_enforces_entries_and_bytes(self) -> None:
        store = BoundedMap("test", max_entries=2, max_bytes=10_000)
        store.set("a", "A" * 100, size_bytes=100)
        store.set("b", "B" * 100, size_bytes=100)
        store.set("c", "C" * 100, size_bytes=100)

        self.assertEqual(len(store), 2)
        self.assertNotIn("a", store)
        self.assertIn("b", store)
        self.assertIn("c", store)
        self.assertGreaterEqual(store.watermark.evictions, 1)
        self.assertLessEqual(store.watermark.bytes, store.max_bytes)

    def test_reject_map_fails_closed(self) -> None:
        store = BoundedMap("test-reject", max_entries=2, max_bytes=10_000,
                           eviction="reject")
        store.set("a", "a", size_bytes=1)
        store.set("b", "b", size_bytes=1)
        with self.assertRaises(CapacityExceeded):
            store.set("c", "c", size_bytes=1)
        self.assertEqual(len(store), 2)
        self.assertEqual(store.watermark.rejections, 1)

    def test_single_oversized_value_rejected(self) -> None:
        store = BoundedMap("test-oversize", max_entries=4, max_bytes=10)
        with self.assertRaises(CapacityExceeded):
            store.set("big", "x" * 100, size_bytes=100)

    def test_queue_entry_and_byte_caps(self) -> None:
        queue = BoundedQueue("wait", max_items=2, max_bytes=100)
        queue.enqueue({"id": 1}, size_bytes=10)
        queue.enqueue({"id": 2}, size_bytes=10)
        with self.assertRaises(CapacityExceeded):
            queue.enqueue({"id": 3}, size_bytes=10)
        self.assertEqual(len(queue), 2)
        self.assertEqual(queue.dequeue(), {"id": 1})
        self.assertEqual(len(queue), 1)

    def test_memory_limits_declare_all_required_classes(self) -> None:
        limits = MemoryLimits()
        for key in (
            "max_tls_sessions", "max_tls_session_bytes",
            "max_pool_connections", "max_pool_bytes",
            "max_handshake_waiters", "max_handshake_bytes",
            "max_backend_states", "max_backend_bytes",
        ):
            self.assertGreater(getattr(limits, key), 0)


if __name__ == "__main__":
    unittest.main()

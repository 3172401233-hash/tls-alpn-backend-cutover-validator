"""Deterministic identifier factory."""

from __future__ import annotations

from itertools import count


class IdFactory:
    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self._counter = count(1)

    def next(self) -> str:
        return f"{self.prefix}-{next(self._counter):06d}"

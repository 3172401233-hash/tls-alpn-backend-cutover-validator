"""Deterministic validator for coherent TLS ALPN backend cutovers.

The package models an edge ingress proxy, SNI routes, certificates, trust
generations, TLS sessions, composite-key connection pools and backend protocol
generations.  It is an executable protocol validator rather than a real TLS
stack: all state transitions and SLO measurements are deterministic and can be
regression tested without network access.
"""

from .acceptance import run_acceptance
from .bounded import CapacityExceeded, MemoryLimits, Watermark
from .factory import build_world
from .performance import BenchmarkResult, run_benchmark
from .scenario import IncidentReport, run_incident

__version__ = "1.0.0"

__all__ = [
    "BenchmarkResult",
    "CapacityExceeded",
    "IncidentReport",
    "MemoryLimits",
    "Watermark",
    "build_world",
    "run_acceptance",
    "run_benchmark",
    "run_incident",
]

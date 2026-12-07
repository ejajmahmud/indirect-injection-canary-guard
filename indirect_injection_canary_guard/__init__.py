"""Indirect Injection Canary Guard: cryptographic boundary tags & canary leakage scanner."""
from .core import (
    BoundaryIntegrityError,
    CanaryFinding,
    CanaryGuard,
    CanaryReport,
    Severity,
    WrappedSegment,
)

__version__ = "0.1.0"
__all__ = [
    "BoundaryIntegrityError",
    "CanaryFinding",
    "CanaryGuard",
    "CanaryReport",
    "Severity",
    "WrappedSegment",
]

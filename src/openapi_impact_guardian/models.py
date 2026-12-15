"""Core data model.

A :class:`Finding` is one classified contract change. Severity is a
property of the *rule* (see ``rules.py``), never guessed at the call site,
so the same change is always classified the same way and every finding can
be explained by looking its rule up in the catalog.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

BREAKING = "breaking"
RISKY = "risky"
SAFE = "safe"
INFO = "info"

SEVERITIES = (BREAKING, RISKY, SAFE, INFO)
SEVERITY_RANK = {BREAKING: 3, RISKY: 2, SAFE: 1, INFO: 0}


@dataclass
class Finding:
    rule: str
    severity: str
    location: str            # human-readable contract location
    message: str
    path: Optional[str] = None      # OpenAPI path template, when applicable
    method: Optional[str] = None    # lowercase HTTP method, when applicable
    detail: dict[str, Any] = field(default_factory=dict)
    waived: bool = False
    waiver: Optional[dict[str, Any]] = None
    impact: Optional[dict[str, Any]] = None   # filled by usage analysis
    consumers: Optional[list[dict[str, Any]]] = None  # declared manifest evidence

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return {k: v for k, v in data.items() if v not in (None, {}, False) or k == "waived"}

    @property
    def endpoint(self) -> Optional[str]:
        if self.path and self.method:
            return f"{self.method.upper()} {self.path}"
        return self.path


@dataclass
class EndpointUsage:
    """Aggregated, privacy-safe usage of one operation."""

    method: str
    path: str                # matched OpenAPI template (never a raw URL)
    calls: int = 0
    clients: set = field(default_factory=set)   # hashed identifiers only
    last_seen: Optional[str] = None
    statuses: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "calls": self.calls,
            "clients": len(self.clients),
            "client_ids_hashed": sorted(self.clients),
            "last_seen": self.last_seen,
            "statuses": dict(sorted(self.statuses.items())),
        }

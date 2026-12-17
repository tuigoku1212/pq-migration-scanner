# pqscan: ignore-file  -- algorithm display names (data, not crypto use)
"""Core data types: findings, and the vocabularies they are described with."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Usage(StrEnum):
    """What the public-key operation is used for, as far as the scanner can tell."""

    KEY_EXCHANGE = "key-exchange"  # key agreement, KEMs and public-key encryption
    SIGNATURE = "signature"  # signatures and authentication
    UNKNOWN = "unknown"  # e.g. key generation or loading, use not visible here


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Severity(StrEnum):
    """Migration urgency, not exploitability.

    Key exchange and encryption come first because recorded traffic can be
    decrypted later ("harvest now, decrypt later"); a signature can only be
    forged once a quantum computer exists.
    """

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(StrEnum):
    VULNERABLE = "quantum-vulnerable"
    PQ_READY = "pq-ready"


CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}

SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
}

FAMILY_LABELS: dict[str, str] = {
    "rsa": "RSA",
    "ec": "EC (ECDSA/ECDH not determined)",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "eddsa": "EdDSA (Ed25519/Ed448)",
    "xdh": "X25519/X448",
    "dsa": "DSA",
    "dh": "Finite-field DH",
    "unspecified": "Algorithm not determined",
    # Post-quantum families: reported as positive "already migrated" findings.
    "hybrid-kem": "Hybrid PQ key exchange",
    "ml-kem": "ML-KEM",
    "ml-dsa": "ML-DSA",
    "slh-dsa": "SLH-DSA",
}

# Compact names for one-line terminal output.
FAMILY_SHORT: dict[str, str] = {
    "rsa": "RSA",
    "ec": "EC",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "eddsa": "EdDSA",
    "xdh": "X25519/X448",
    "dsa": "DSA",
    "dh": "DH",
    "unspecified": "undetermined",
    "hybrid-kem": "hybrid PQ KEM",
    "ml-kem": "ML-KEM",
    "ml-dsa": "ML-DSA",
    "slh-dsa": "SLH-DSA",
}

PQ_FAMILIES = frozenset({"hybrid-kem", "ml-kem", "ml-dsa", "slh-dsa"})

USAGE_LABELS: dict[Usage, str] = {
    Usage.KEY_EXCHANGE: "key exchange / encryption",
    Usage.SIGNATURE: "signature / authentication",
    Usage.UNKNOWN: "usage not determined",
}


@dataclass(slots=True)
class Finding:
    rule_id: str
    family: str
    usage: Usage
    confidence: Confidence
    path: str
    line: int
    column: int | None  # 1-based, in Unicode code points
    snippet: str
    message: str
    language: str
    in_tests: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def status(self) -> Status:
        return Status.PQ_READY if self.family in PQ_FAMILIES else Status.VULNERABLE

    @property
    def severity(self) -> Severity:
        if self.status == Status.PQ_READY:
            return Severity.INFO
        if self.usage == Usage.KEY_EXCHANGE:
            return Severity.HIGH
        if self.usage == Usage.SIGNATURE:
            return Severity.MEDIUM
        return Severity.LOW

    @property
    def family_label(self) -> str:
        return FAMILY_LABELS.get(self.family, self.family)

    @property
    def curve(self) -> str | None:
        """The elliptic curve under one name for all its aliases (P-256, not prime256v1)."""
        return self.extra.get("curve")

    @property
    def fingerprint(self) -> str:
        """Stable id that survives line moves (used for SARIF partialFingerprints)."""
        normalized = " ".join(self.snippet.split())
        key = "|".join((self.rule_id, self.path, self.family, self.usage, normalized))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        from pq_migration_scanner.rules import hint_for

        hint_id, hint = hint_for(self)
        return {
            "rule_id": self.rule_id,
            "status": str(self.status),
            "family": self.family,
            "family_label": self.family_label,
            "curve": self.curve,
            "usage": str(self.usage),
            "severity": str(self.severity),
            "confidence": str(self.confidence),
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "message": self.message,
            "language": self.language,
            "in_tests": self.in_tests,
            "hint_id": hint_id,
            "hint": hint,
            "fingerprint": self.fingerprint,
        }

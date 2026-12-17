# pqscan: ignore-file  -- algorithm display names (data, not crypto use)
"""CycloneDX 1.6 CBOM: one cryptographic-asset component per algorithm family, primitive and curve.

Each finding becomes an ``evidence.occurrences`` entry (path, line, offset)
of the component it belongs to. Quantum-vulnerable families carry
``nistQuantumSecurityLevel: 0``; post-quantum families are included too, so the
CBOM shows both what is left to migrate and what already has been.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pq_migration_scanner.models import Finding, Status, Usage
from pq_migration_scanner.report import TOOL_NAME, __version__
from pq_migration_scanner.scanner import ScanResult

_NAMES = {
    "rsa": "RSA",
    "ec": "EC",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "eddsa": "EdDSA",
    "xdh": "X25519/X448",
    "dsa": "DSA",
    "dh": "DH",
    "unspecified": "Public-key algorithm (not identified)",
    "hybrid-kem": "Hybrid ML-KEM key exchange",
    "ml-kem": "ML-KEM",
    "ml-dsa": "ML-DSA",
    "slh-dsa": "SLH-DSA",
}


def primitive(f: Finding) -> str:
    """CycloneDX algorithmProperties.primitive for a finding."""
    family, usage = f.family, f.usage
    if family in ("hybrid-kem", "ml-kem"):
        return "kem"
    if family in ("ml-dsa", "slh-dsa", "ecdsa", "eddsa", "dsa"):
        return "signature"
    if family in ("ecdh", "xdh", "dh"):
        return "key-agree"
    if family == "rsa":
        return {Usage.KEY_EXCHANGE: "pke", Usage.SIGNATURE: "signature"}.get(usage, "unknown")
    if family == "ec":
        return {Usage.KEY_EXCHANGE: "key-agree", Usage.SIGNATURE: "signature"}.get(usage, "unknown")
    return "unknown"


def build_cbom(result: ScanResult, *, timestamp: datetime | None = None) -> dict[str, Any]:
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in result.findings:
        groups.setdefault((f.family, primitive(f), f.curve or ""), []).append(f)

    components = []
    for (family, prim, curve), findings in sorted(groups.items()):
        status = findings[0].status
        algorithm: dict[str, Any] = {"primitive": prim}
        if curve:
            algorithm["curve"] = curve
        if status == Status.VULNERABLE:
            algorithm["nistQuantumSecurityLevel"] = 0
        occurrences = []
        for f in findings:
            occurrence: dict[str, Any] = {
                "location": f.path,
                "line": f.line,
                "additionalContext": f"{f.rule_id}: {f.message}",
            }
            if f.column:
                occurrence["offset"] = f.column - 1
            occurrences.append(occurrence)
        usages = sorted({str(f.usage) for f in findings})
        name = _NAMES.get(family, family)
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/algorithm/{family}/{prim}" + (f"/{curve}" if curve else ""),
                "name": f"{name} {curve}" if curve else name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algorithm,
                },
                "evidence": {"occurrences": occurrences},
                "properties": [
                    {"name": f"{TOOL_NAME}:status", "value": str(status)},
                    {"name": f"{TOOL_NAME}:usage", "value": ",".join(usages)},
                    {"name": f"{TOOL_NAME}:occurrences", "value": str(len(findings))},
                ],
            }
        )

    when = timestamp or datetime.now(UTC)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": when.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [{"type": "application", "name": TOOL_NAME, "version": __version__}]
            },
        },
        "components": components,
    }


def render_cbom(result: ScanResult) -> str:
    return json.dumps(build_cbom(result), indent=2, ensure_ascii=False) + "\n"

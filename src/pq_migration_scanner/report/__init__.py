"""Output formats: terminal text, JSON, SARIF 2.1.0 and CycloneDX 1.6 CBOM."""

from __future__ import annotations

from collections import Counter
from typing import Any

from pq_migration_scanner import __version__
from pq_migration_scanner.models import Status
from pq_migration_scanner.scanner import ScanResult

TOOL_NAME = "pq-migration-scanner"
TOOL_URI = "https://github.com/tuigoku1212/pq-migration-scanner"

__all__ = ["TOOL_NAME", "TOOL_URI", "__version__", "summarize"]


def summarize(result: ScanResult) -> dict[str, Any]:
    """Counts shared by the text and JSON reports."""
    vulnerable = [f for f in result.findings if f.status == Status.VULNERABLE]
    pq_ready = [f for f in result.findings if f.status == Status.PQ_READY]
    by_family_usage: dict[str, dict[str, int]] = {}
    for f in vulnerable:
        row = by_family_usage.setdefault(f.family, {})
        row[str(f.usage)] = row.get(str(f.usage), 0) + 1
    return {
        "files_scanned": result.files_scanned,
        "files_by_kind": dict(sorted(result.files_by_kind.items())),
        "files_skipped": dict(sorted(result.skipped.items())),
        "files_suppressed": result.files_suppressed,
        "parse_errors": len(result.parse_errors),
        "findings": len(result.findings),
        "quantum_vulnerable": len(vulnerable),
        "pq_ready": len(pq_ready),
        "suppressed_inline": result.suppressed,
        "in_tests": sum(1 for f in vulnerable if f.in_tests),
        "files_with_findings": len({f.path for f in vulnerable}),
        "by_severity": _count(str(f.severity) for f in result.findings),
        "by_usage": _count(str(f.usage) for f in vulnerable),
        "by_family": _count(f.family for f in vulnerable),
        "by_family_usage": dict(sorted(by_family_usage.items())),
        "by_confidence": _count(str(f.confidence) for f in vulnerable),
        "by_rule": _count(f.rule_id for f in result.findings),
        "by_language": _count(f.language for f in vulnerable),
    }


def _count(values: Any) -> dict[str, int]:
    return dict(sorted(Counter(values).items(), key=lambda kv: (-kv[1], kv[0])))

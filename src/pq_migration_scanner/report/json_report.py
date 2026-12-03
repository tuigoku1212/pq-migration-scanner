"""JSON output: summary counts plus every finding. Deterministic (no timestamps)."""

from __future__ import annotations

import json

from pq_migration_scanner.report import TOOL_NAME, __version__, summarize
from pq_migration_scanner.scanner import ScanResult

SCHEMA_VERSION = 1


def render_json(result: ScanResult) -> str:
    document = {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "schema_version": SCHEMA_VERSION,
        "roots": result.roots,
        "options": {
            "include_tests": result.options.include_tests,
            "min_confidence": str(result.options.min_confidence),
            "use_gitignore": result.options.use_gitignore,
            "excludes": result.options.excludes,
        },
        "summary": summarize(result),
        "parse_errors": [{"path": p, "error": e} for p, e in result.parse_errors],
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"

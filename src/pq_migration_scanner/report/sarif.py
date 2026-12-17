"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.

Design choices:

* Only quantum-vulnerable findings become results. Positive "already
  post-quantum" findings would show up as alerts, which is the wrong signal.
* No ``security-severity`` property: this is a migration inventory, not a
  list of vulnerabilities, so results surface as warnings (key exchange,
  signatures) and notes (usage not determined) rather than security alerts.
* Paths are relative to the scan root with ``uriBaseId: %SRCROOT%``, which is
  what code scanning expects when the scan runs from the repository root.
"""

from __future__ import annotations

import json
from typing import Any

from pq_migration_scanner.models import Finding, Severity, Status
from pq_migration_scanner.report import TOOL_NAME, TOOL_URI, __version__
from pq_migration_scanner.rules import HINTS, RULES, hint_for
from pq_migration_scanner.scanner import ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL = {
    Severity.HIGH: "warning",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _rule_descriptor(rule_id: str) -> dict[str, Any]:
    rule = RULES[rule_id]
    help_text = (
        f"{rule.description}\n\nMigration notes:\n"
        f"- Key exchange / encryption: {HINTS['key-exchange']}\n"
        f"- Signatures: {HINTS['signature']}"
    )
    help_markdown = (
        f"{rule.description}\n\n"
        f"**Key exchange / encryption.** {HINTS['key-exchange']}\n\n"
        f"**Signatures.** {HINTS['signature']}\n\n"
        "Using RSA or elliptic-curve cryptography today is normal; this result is an "
        "inventory entry for post-quantum migration planning, not a vulnerability."
    )
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": help_text, "markdown": help_markdown},
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["cryptography", "post-quantum", "crypto-inventory"],
            "precision": rule.precision,
        },
    }


def _result(f: Finding, rule_index: int) -> dict[str, Any]:
    _, hint = hint_for(f)
    region: dict[str, Any] = {"startLine": f.line, "snippet": {"text": f.snippet}}
    if f.column:
        region["startColumn"] = f.column
    label = f"{f.family_label}, curve {f.curve}" if f.curve else f.family_label
    properties: dict[str, Any] = {
        "family": f.family,
        "usage": str(f.usage),
        "severity": str(f.severity),
        "confidence": str(f.confidence),
        "inTests": f.in_tests,
    }
    if f.curve:
        properties["curve"] = f.curve
    return {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL[f.severity],
        "message": {
            "text": f"{label}, {f.usage}: {f.message}. Migration urgency: {f.severity}. {hint}"
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {"pqScannerFingerprint/v1": f.fingerprint},
        "properties": properties,
    }


def build_sarif(result: ScanResult) -> dict[str, Any]:
    findings = [f for f in result.findings if f.status == Status.VULNERABLE]
    rule_ids = sorted({f.rule_id for f in findings})
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": TOOL_URI,
                        "rules": [_rule_descriptor(r) for r in rule_ids],
                    }
                },
                "automationDetails": {"id": f"{TOOL_NAME}/"},
                "columnKind": "unicodeCodePoints",
                "results": [_result(f, index[f.rule_id]) for f in findings],
                "properties": {
                    "filesScanned": result.files_scanned,
                    "suppressedInline": result.suppressed,
                    "pqReadyFindings": sum(
                        1 for f in result.findings if f.status == Status.PQ_READY
                    ),
                },
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(build_sarif(result), indent=2, ensure_ascii=False) + "\n"

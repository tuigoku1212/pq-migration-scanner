from __future__ import annotations

import json
import re
from datetime import UTC, datetime

import pytest

from conftest import FIXTURES, run_scan
from pq_migration_scanner.report.cbom import build_cbom, render_cbom
from pq_migration_scanner.report.json_report import render_json
from pq_migration_scanner.report.sarif import build_sarif
from pq_migration_scanner.report.text import render_text
from pq_migration_scanner.rules import RULES


@pytest.fixture(scope="module")
def result():
    return run_scan(FIXTURES)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

SARIF_LEVELS = {"none", "note", "warning", "error"}
PRECISIONS = {"very-high", "high", "medium", "low"}


def check_sarif(log: dict) -> None:
    """Structural checks for the parts of SARIF 2.1.0 that code scanning reads."""
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-2.1.0.json")
    assert isinstance(log["runs"], list)
    assert len(log["runs"]) == 1
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert isinstance(driver["name"], str)
    assert driver["name"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", driver["semanticVersion"])
    rules = driver["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)), "rule ids must be unique"
    for rule in rules:
        assert set(rule) >= {"id", "name", "shortDescription", "fullDescription", "help"}
        assert rule["shortDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["help"]["markdown"]
        assert rule["defaultConfiguration"]["level"] in SARIF_LEVELS
        assert rule["properties"]["precision"] in PRECISIONS
        assert "security-severity" not in rule["properties"]
    assert run["columnKind"] in {"utf16CodeUnits", "unicodeCodePoints"}
    for res in run["results"]:
        assert res["ruleId"] == ids[res["ruleIndex"]]
        assert res["level"] in SARIF_LEVELS
        assert res["message"]["text"]
        (location,) = res["locations"]
        physical = location["physicalLocation"]
        uri = physical["artifactLocation"]["uri"]
        assert not uri.startswith("/")
        assert "\\" not in uri
        assert physical["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        region = physical["region"]
        assert isinstance(region["startLine"], int)
        assert region["startLine"] >= 1
        if "startColumn" in region:
            assert region["startColumn"] >= 1
        fingerprints = res["partialFingerprints"]
        assert all(isinstance(v, str) and v for v in fingerprints.values())


def test_sarif_structure(result) -> None:
    log = build_sarif(result)
    check_sarif(log)
    json.dumps(log)  # serialisable


def test_sarif_contains_only_vulnerable_findings(result) -> None:
    log = build_sarif(result)
    results = log["runs"][0]["results"]
    vulnerable = [f for f in result.findings if f.status == "quantum-vulnerable"]
    assert len(results) == len(vulnerable)
    assert "pq.in-use" not in {r["ruleId"] for r in results}
    assert log["runs"][0]["properties"]["pqReadyFindings"] > 0


def test_sarif_levels_follow_urgency(result) -> None:
    results = build_sarif(result)["runs"][0]["results"]
    by_severity = {r["properties"]["severity"]: r["level"] for r in results}
    assert by_severity == {"high": "warning", "medium": "warning", "low": "note"}


def test_sarif_fingerprints_are_unique(result) -> None:
    results = build_sarif(result)["runs"][0]["results"]
    prints = [r["partialFingerprints"]["pqScannerFingerprint/v1"] for r in results]
    assert len(prints) == len(set(prints))


def test_empty_sarif_is_valid(tmp_path) -> None:
    check_sarif(build_sarif(run_scan(tmp_path)))


# ---------------------------------------------------------------------------
# CycloneDX 1.6 CBOM
# ---------------------------------------------------------------------------


def test_cbom_validates_against_cyclonedx_1_6(result) -> None:
    validation = pytest.importorskip("cyclonedx.validation.json")
    schema = pytest.importorskip("cyclonedx.schema")
    validator = validation.JsonStrictValidator(schema.SchemaVersion.V1_6)
    errors = validator.validate_str(render_cbom(result))
    assert errors is None, errors


def test_cbom_components(result) -> None:
    bom = build_cbom(result, timestamp=datetime(2026, 1, 1, tzinfo=UTC))
    assert bom["metadata"]["timestamp"] == "2026-01-01T00:00:00Z"
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    rsa_pke = by_ref["crypto/algorithm/rsa/pke"]
    assert rsa_pke["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    hybrid = by_ref["crypto/algorithm/hybrid-kem/kem"]
    assert "nistQuantumSecurityLevel" not in hybrid["cryptoProperties"]["algorithmProperties"]
    total = sum(len(c["evidence"]["occurrences"]) for c in bom["components"])
    assert total == len(result.findings)


# ---------------------------------------------------------------------------
# JSON and text
# ---------------------------------------------------------------------------


def test_json_report(result) -> None:
    document = json.loads(render_json(result))
    summary = document["summary"]
    assert summary["findings"] == len(document["findings"])
    assert summary["quantum_vulnerable"] + summary["pq_ready"] == summary["findings"]
    assert sum(summary["by_usage"].values()) == summary["quantum_vulnerable"]
    for finding in document["findings"]:
        assert finding["rule_id"] in RULES
        assert finding["severity"] in {"high", "medium", "low", "info"}
        assert finding["hint"]


def test_json_is_deterministic(result) -> None:
    assert render_json(result) == render_json(run_scan(FIXTURES))


def test_text_report_sections(result) -> None:
    text = render_text(result)
    assert "Quantum-vulnerable public-key crypto:" in text
    assert "harvest now, decrypt later" in text
    assert "Migration notes" in text
    assert "ML-KEM" in text
    assert "\033[" not in text


def test_text_report_with_color(result) -> None:
    assert "\033[" in render_text(result, color=True)


def test_text_report_when_clean(tmp_path) -> None:
    text = render_text(run_scan(tmp_path))
    assert "No quantum-vulnerable public-key cryptography found." in text

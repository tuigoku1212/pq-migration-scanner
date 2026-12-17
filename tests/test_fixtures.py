"""Each fixture file states its expected findings in ``expect:`` comments.

The comparison is exact: a missing finding is a recall bug, an extra one a
precision bug. Lines without an annotation must produce nothing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import FIXTURES, expectations, observed, run_scan

ANNOTATED = sorted(p for p in FIXTURES.rglob("*") if p.is_file() and p.name != "jwks.json")


@pytest.mark.parametrize("path", ANNOTATED, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_fixture_matches_annotations(path: Path) -> None:
    result = run_scan(path.parent)
    assert observed(result, path.name) == expectations(path)


def test_jwks_json() -> None:
    result = run_scan(FIXTURES / "config" / "jwks.json")
    assert observed(result, "jwks.json") == {
        (3, "jose.jwk", "rsa", "signature", ""),
        (4, "jose.jwk", "ecdh", "key-exchange", "P-256"),
        (5, "jose.jwk", "eddsa", "signature", ""),
    }


def test_jwk_snippet_redacts_key_values() -> None:
    result = run_scan(FIXTURES / "config" / "jwks.json")
    rsa = next(f for f in result.findings if f.family == "rsa")
    assert "FAKEmodulus" not in rsa.snippet
    assert "<redacted>" in rsa.snippet


def test_suppression_comments_are_counted() -> None:
    result = run_scan(FIXTURES / "python")
    assert result.suppressed == 2


def test_python_findings_carry_columns_and_messages() -> None:
    result = run_scan(FIXTURES / "python" / "app_crypto.py")
    keygen = next(f for f in result.findings if f.line == 9)
    assert keygen.column == 7
    assert "rsa.generate_private_key" in keygen.message
    assert keygen.confidence == "high"
    isinstance_check = next(f for f in result.findings if "isinstance" in f.snippet)
    assert isinstance_check.confidence == "medium"


def test_import_only_finding_is_low_confidence() -> None:
    result = run_scan(FIXTURES / "python" / "import_only.py")
    (finding,) = result.findings
    assert finding.confidence == "low"
    assert finding.severity == "high"  # DH is key exchange, whatever the confidence


def test_go_curve_preferences_message_lists_curves() -> None:
    result = run_scan(FIXTURES / "go" / "server.go")
    prefs = next(f for f in result.findings if f.rule_id == "go.tls-curve-preferences")
    assert "X25519, CurveP256" in prefs.message


def test_hybrid_group_list_folds_classical_fallbacks() -> None:
    result = run_scan(FIXTURES / "config" / "sshd_config")
    pq = next(f for f in result.findings if f.rule_id == "pq.in-use")
    assert "curve25519-sha256" in pq.message
    assert "ecdh-sha2-nistp256" in pq.message
    assert pq.severity == "info"


def test_bare_python_class_reference_is_medium(tmp_path) -> None:
    (tmp_path / "registry.py").write_text(
        "from paramiko import RSAKey\n\nKEY_CLASSES = [RSAKey]\nkey = RSAKey.generate(2048)\n"
    )
    confidence = {f.line: f.confidence for f in run_scan(tmp_path).findings}
    assert confidence == {3: "medium", 4: "high"}

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES
from pq_migration_scanner.cli import main

SIG_ONLY = FIXTURES / "config" / "sshd_config"  # pq-ready kex + signatures


def test_default_text_output(capsys) -> None:
    assert main([str(FIXTURES / "go"), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "server.go" in out
    assert "go.tls-curve-preferences" in out


@pytest.mark.parametrize(
    ("threshold", "code"),
    [("never", 0), ("high", 0), ("medium", 1), ("low", 1)],
)
def test_fail_on_threshold(threshold, code, capsys) -> None:
    # sshd_config has signatures (medium) but its key exchange is already hybrid.
    assert main([str(SIG_ONLY), "--fail-on", threshold, "-f", "json"]) == code
    capsys.readouterr()


def test_fail_on_high_with_key_exchange(capsys) -> None:
    assert main([str(FIXTURES / "config" / "nginx.conf"), "--fail-on", "high"]) == 1
    capsys.readouterr()


def test_pq_ready_findings_never_fail(tmp_path, capsys) -> None:
    (tmp_path / "openssl.cnf").write_text("Groups = X25519MLKEM768\n")
    assert main([str(tmp_path), "--fail-on", "low"]) == 0
    assert "Already post-quantum or hybrid: 1" in capsys.readouterr().out


def test_json_to_file(tmp_path, capsys) -> None:
    out = tmp_path / "report.json"
    assert main([str(FIXTURES / "js"), "-f", "json", "-o", str(out)]) == 0
    assert capsys.readouterr().out == ""
    document = json.loads(out.read_text())
    assert document["tool"]["name"] == "pq-migration-scanner"
    assert document["summary"]["files_scanned"] == 4


@pytest.mark.parametrize("fmt", ["sarif", "cbom"])
def test_machine_formats_are_json(fmt, capsys) -> None:
    assert main([str(FIXTURES / "java"), "-f", fmt]) == 0
    json.loads(capsys.readouterr().out)


def test_min_confidence_filters(capsys) -> None:
    main([str(FIXTURES / "python" / "import_only.py"), "-f", "json"])
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 1
    main([str(FIXTURES / "python" / "import_only.py"), "-f", "json", "--min-confidence", "medium"])
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 0


def test_include_tests_flag(tmp_path, capsys) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "keys.go").write_text(
        'package t\nimport "crypto/ecdh"\nvar _ = ecdh.P256\n'
    )
    main([str(tmp_path), "-f", "json"])
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 0
    main([str(tmp_path), "-f", "json", "--include-tests"])
    document = json.loads(capsys.readouterr().out)
    assert document["summary"]["in_tests"] == 1


def test_list_rules(capsys) -> None:
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "py.cryptography" in out
    assert "ec.curve" in out
    assert "pq.in-use" in out


def test_missing_path_is_a_usage_error(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["/definitely/not/here"])
    assert exc.value.code == 2
    assert "path not found" in capsys.readouterr().err


def test_module_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "pq_migration_scanner", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.startswith("pqscan ")


def test_self_scan_is_clean(capsys) -> None:
    repo = Path(__file__).resolve().parents[1]
    assert main([str(repo), "--fail-on", "low", "-f", "json"]) == 0
    summary = json.loads(capsys.readouterr().out)["summary"]
    assert summary["quantum_vulnerable"] == 0

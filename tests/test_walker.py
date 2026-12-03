from __future__ import annotations

from pathlib import Path

import pytest

from conftest import run_scan
from pq_migration_scanner.walker import classify_file, compile_pattern, is_ignored, is_test_path

GO_RSA = 'package x\n\nimport "crypto/rsa"\n\nvar _ = rsa.GenerateKey\n'


def write(root: Path, rel: str, text: str = GO_RSA) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def scanned_paths(root: Path, **options: object) -> set[str]:
    # An absolute root yields root-relative paths.
    return {f.path for f in run_scan(root, **options).findings}


@pytest.mark.parametrize(
    ("pattern", "path", "is_dir", "expected"),
    [
        ("*.go", "a/b/c.go", False, True),
        ("/build", "build", True, True),
        ("/build", "src/build", True, False),
        ("generated/", "x/generated", True, True),
        ("generated/", "x/generated", False, False),
        ("docs/**/*.go", "docs/a/b/c.go", False, True),
        ("**/fixtures", "a/b/fixtures", True, True),
        ("a?c.go", "abc.go", False, True),
        ("[ab].go", "c.go", False, False),
    ],
)
def test_gitignore_patterns(pattern, path, is_dir, expected) -> None:
    compiled = compile_pattern(pattern)
    assert compiled is not None
    assert is_ignored(path, is_dir, [compiled]) is expected


def test_negation_reincludes() -> None:
    patterns = [compile_pattern("*.go"), compile_pattern("!keep.go")]
    assert is_ignored("x/keep.go", False, [p for p in patterns if p]) is False
    assert is_ignored("x/drop.go", False, [p for p in patterns if p]) is True


def test_comments_and_blank_lines_are_not_patterns() -> None:
    assert compile_pattern("# comment") is None
    assert compile_pattern("   ") is None
    assert compile_pattern("") is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/test_x.py", True),
        ("pkg/server_test.go", True),
        ("web/app.spec.ts", True),
        ("web/app.test.mjs", True),
        ("src/main/java/KeysTest.java", True),
        ("pkg/testdata/key.pem", True),
        ("test-d/api.ts", True),
        ("tests_e2e/run.py", True),
        ("testimony/entry.py", False),
        ("conftest.py", True),
        ("src/attestation.py", False),
        ("pkg/server.go", False),
        ("contest/entry.py", False),
    ],
)
def test_test_path_detection(path, expected) -> None:
    assert is_test_path(path) is expected


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("main.go", "go"),
        ("app.tsx", "javascript"),
        ("Keys.kt", "java"),
        ("settings.yaml", "config"),
        ("sshd_config", "config"),
        (".env.production", "config"),
        ("id_rsa", "key"),
        ("ssh_host_ed25519_key", "key"),
        ("server.crt", "key"),
        ("package-lock.json", None),
        ("package.json", None),
        ("bundle.min.js", None),
        ("README.md", None),
        ("logo.png", None),
    ],
)
def test_classify_file(name, kind) -> None:
    assert classify_file(name) == kind


def test_default_excludes_and_test_toggle(tmp_path) -> None:
    write(tmp_path, "pkg/keys.go")
    write(tmp_path, "vendor/lib/keys.go")
    write(tmp_path, "node_modules/lib/keys.go")
    write(tmp_path, ".git/hooks/keys.go")
    write(tmp_path, "pkg/keys_test.go")
    write(tmp_path, "testdata/keys.go")
    assert scanned_paths(tmp_path) == {"pkg/keys.go"}
    assert scanned_paths(tmp_path, include_tests=True) == {
        "pkg/keys.go",
        "pkg/keys_test.go",
        "testdata/keys.go",
    }


def test_in_tests_flag(tmp_path) -> None:
    write(tmp_path, "pkg/keys.go")
    write(tmp_path, "pkg/keys_test.go")
    result = run_scan(tmp_path, include_tests=True)
    flags = {Path(f.path).name: f.in_tests for f in result.findings}
    assert flags == {"keys.go": False, "keys_test.go": True}


def test_gitignore_nested_and_pqscanignore(tmp_path) -> None:
    write(tmp_path, "a/keys.go")
    write(tmp_path, "b/keys.go")
    write(tmp_path, "c/gen/keys.go")
    write(tmp_path, "c/keep/keys.go")
    write(tmp_path, "d/keys.go")
    (tmp_path / ".gitignore").write_text("/a/\n")
    (tmp_path / "c" / ".gitignore").write_text("gen/\n")
    (tmp_path / ".pqscanignore").write_text("d/\n")
    assert scanned_paths(tmp_path) == {"b/keys.go", "c/keep/keys.go"}
    assert scanned_paths(tmp_path, use_gitignore=False) == {
        "a/keys.go",
        "b/keys.go",
        "c/gen/keys.go",
        "c/keep/keys.go",
    }


def test_command_line_excludes(tmp_path) -> None:
    write(tmp_path, "a/keys.go")
    write(tmp_path, "b/keys.go")
    assert scanned_paths(tmp_path, excludes=["b/"]) == {"a/keys.go"}


def test_large_and_binary_files_are_skipped(tmp_path) -> None:
    write(tmp_path, "big.go", GO_RSA + "//" + "x" * 5000 + "\n")
    (tmp_path / "blob.go").write_bytes(b"package x\x00\x01")
    result = run_scan(tmp_path, max_file_size=1000)
    assert result.findings == []
    assert result.skipped == {"too-large": 1, "binary": 1}


def test_file_level_suppression(tmp_path) -> None:
    write(tmp_path, "tables.go", "// pqscan: ignore-file  (algorithm tables)\n" + GO_RSA)
    result = run_scan(tmp_path)
    assert result.findings == []
    assert result.files_suppressed == 1


def test_paths_are_relative_to_the_given_root(tmp_path, monkeypatch) -> None:
    write(tmp_path, "src/keys.go")
    monkeypatch.chdir(tmp_path)
    result = run_scan("src")
    assert [f.path for f in result.findings] == ["src/keys.go"]
    absolute = run_scan(tmp_path / "src")
    assert [f.path for f in absolute.findings] == ["keys.go"]


def test_minified_javascript_is_skipped(tmp_path) -> None:
    bundle = "var a=require('crypto').createECDH('prime256v1');" + "x=1;" * 2000 + "\n"
    (tmp_path / "bundle.js").write_text(bundle)
    (tmp_path / "app.js").write_text("const e = require('crypto').createECDH('prime256v1')\n")
    result = run_scan(tmp_path)
    assert {f.path for f in result.findings} == {"app.js"}
    assert result.skipped == {"minified": 1}

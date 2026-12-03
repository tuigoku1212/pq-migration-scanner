"""File discovery: gitignore-style excludes, test detection, language routing."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "vendor",
        "third_party",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "dist",
        "build",
        "target",
        ".gradle",
        ".next",
        ".nuxt",
        "coverage",
        ".idea",
        ".vscode",
    }
)

TEST_DIR_NAMES = frozenset(
    {
        "test",
        "tests",
        "testing",
        "__tests__",
        "testdata",
        "test-data",
        "test_data",
        "spec",
        "specs",
        "fixtures",
        "__fixtures__",
        "__mocks__",
        "e2e",
        "integration-tests",
        "integration_tests",
        "testutil",
        "testutils",
        "test-utils",
    }
)
# test-d, tests_e2e, test.integration ...
_TEST_DIR_PREFIX = re.compile(r"tests?[-_.]\w[\w.-]*")


def is_test_dir(name: str) -> bool:
    lowered = name.lower()
    return lowered in TEST_DIR_NAMES or bool(_TEST_DIR_PREFIX.fullmatch(lowered))


TEST_FILE = re.compile(
    r"^(?:test_.*\.py|.*_test\.py|conftest\.py|.*_test\.go"
    r"|.*\.(?:test|spec)\.[cm]?[jt]sx?|.*(?:Test|Tests|IT)\.(?:java|kt))$"
)

LANGUAGE_BY_EXT = {
    ".py": "python",
    ".pyi": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".mts": "javascript",
    ".cts": "javascript",
    ".tsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".kt": "java",
    ".kts": "java",
}
KEY_EXTS = frozenset(
    {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".p8", ".pk8", ".spki", ".asc"}
)
KEY_NAMES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "authorized_keys",
        "authorized_keys2",
        "known_hosts",
    }
)
SSH_HOST_KEY = re.compile(r"^ssh_host_\w+_key$")
CONFIG_EXTS = frozenset(
    {
        ".json",
        ".jsonc",
        ".json5",
        ".jwks",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".cnf",
        ".properties",
        ".env",
        ".tf",
        ".hcl",
        ".xml",
    }
)
CONFIG_NAMES = frozenset({"Caddyfile", "sshd_config", "ssh_config", "go.mod", "go.work"})
SKIP_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "poetry.lock",
        "uv.lock",
        "Cargo.lock",
        "composer.lock",
        "Gemfile.lock",
        # Package manifests: keywords and descriptions name algorithms, they do not use them.
        "package.json",
        "pyproject.toml",
        "setup.cfg",
        "Cargo.toml",
        "composer.json",
        "bower.json",
        "deno.json",
        "deno.jsonc",
        "jsconfig.json",
    }
)
SKIP_SUFFIXES = (".min.js", ".min.mjs", ".map", ".bundle.js")


def classify_file(name: str) -> str | None:
    """Detector kind for a file name, or None if the file is not scanned."""
    if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES) or name.startswith("tsconfig"):
        return None
    ext = os.path.splitext(name)[1].lower()
    if ext in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[ext]
    if ext in KEY_EXTS or name in KEY_NAMES or SSH_HOST_KEY.match(name):
        return "key"
    if ext in CONFIG_EXTS or name in CONFIG_NAMES or name.startswith(".env"):
        return "config"
    return None


def is_test_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(is_test_dir(part) for part in parts[:-1]):
        return True
    return bool(TEST_FILE.match(parts[-1]))


# ---------------------------------------------------------------------------
# gitignore-style patterns
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IgnorePattern:
    regex: re.Pattern[str]
    negate: bool
    dir_only: bool
    base: str  # directory (relative, posix) that the pattern is relative to


def _translate(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j + 1
                continue
        elif c == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def compile_pattern(line: str, base: str = "") -> IgnorePattern | None:
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return None
    line = re.sub(r"(?<!\\)\s+$", "", line)
    negate = line.startswith("!")
    if negate or line.startswith(("\\#", "\\!")):
        line = line[1:]
    dir_only = line.endswith("/")
    line = line.rstrip("/")
    if not line:
        return None
    anchored = "/" in line
    body = _translate(line.lstrip("/"))
    regex = "^" + body + "$" if anchored else "^(?:.*/)?" + body + "$"
    try:
        compiled = re.compile(regex)
    except re.error:
        return None
    return IgnorePattern(compiled, negate, dir_only, base)


def read_ignore_file(path: Path, base: str) -> list[IgnorePattern]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [p for p in (compile_pattern(line, base) for line in text.splitlines()) if p]


def is_ignored(rel_posix: str, is_dir: bool, patterns: list[IgnorePattern]) -> bool:
    ignored = False
    for p in patterns:
        if p.dir_only and not is_dir:
            continue
        if p.base:
            if not rel_posix.startswith(p.base + "/"):
                continue
            sub = rel_posix[len(p.base) + 1 :]
        else:
            sub = rel_posix
        if p.regex.match(sub):
            ignored = not p.negate
    return ignored


@dataclass(frozen=True, slots=True)
class Candidate:
    path: Path
    rel: str  # posix path relative to the scan root
    kind: str
    in_tests: bool


def walk(
    root: Path,
    *,
    include_tests: bool,
    excludes: list[str],
    use_gitignore: bool,
    skipped: dict[str, int],
) -> Iterator[Candidate]:
    """Yield the files under ``root`` that a detector understands."""
    extra = [p for p in (compile_pattern(e) for e in excludes) if p]
    root_patterns = list(extra)
    pqscanignore = root / ".pqscanignore"
    if pqscanignore.is_file():
        root_patterns += read_ignore_file(pqscanignore, "")
    patterns_for: dict[str, list[IgnorePattern]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        parent = rel_dir.rsplit("/", 1)[0] if "/" in rel_dir else ""
        inherited = patterns_for.get(parent, root_patterns) if rel_dir else root_patterns
        patterns = list(inherited)
        if use_gitignore and (Path(dirpath) / ".gitignore").is_file():
            patterns += read_ignore_file(Path(dirpath) / ".gitignore", rel_dir)
            patterns += extra  # command-line excludes keep priority over .gitignore negations
        patterns_for[rel_dir] = patterns

        kept = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in DEFAULT_EXCLUDED_DIRS or is_ignored(rel, True, patterns):
                continue
            if os.path.islink(os.path.join(dirpath, d)):
                continue
            if not include_tests and is_test_dir(d):
                skipped["test-dirs"] = skipped.get("test-dirs", 0) + 1
                continue
            kept.append(d)
        dirnames[:] = kept

        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            kind = classify_file(name)
            if kind is None:
                continue
            if is_ignored(rel, False, patterns):
                skipped["ignored"] = skipped.get("ignored", 0) + 1
                continue
            in_tests = is_test_path(rel)
            if in_tests and not include_tests:
                skipped["test-files"] = skipped.get("test-files", 0) + 1
                continue
            yield Candidate(full, rel, kind, in_tests)

"""Scan orchestration: walk, route each file to its detectors, suppress, de-duplicate."""

from __future__ import annotations

import os
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from pq_migration_scanner.detectors import config, golang, java, javascript, keys, python_ast
from pq_migration_scanner.detectors.common import FileContext
from pq_migration_scanner.models import CONFIDENCE_RANK, Confidence, Finding, Usage
from pq_migration_scanner.textutil import file_is_suppressed, line_is_suppressed
from pq_migration_scanner.walker import Candidate, classify_file, is_test_path, walk

DEFAULT_MAX_FILE_SIZE = 2_000_000
MINIFIED_LINE = 5_000

Detector = Callable[[FileContext], None]

DETECTORS: dict[str, list[Detector]] = {
    "python": [python_ast.detect, keys.detect_text],
    "javascript": [javascript.detect, keys.detect_text],
    "go": [golang.detect, keys.detect_text],
    "java": [java.detect, keys.detect_text],
    "config": [config.detect, keys.detect_text],
    "key": [keys.detect_text],
}

# Token-level rules lose ties against API- or format-specific rules on the same line.
GENERIC_RULES = frozenset(
    {"jose.alg", "ssh.algorithm", "tls.cipher-suite", "tls.groups", "js.webcrypto", "ec.curve"}
    | {"py.import", "go.import"}
)
BINARY_KEY_EXTS = frozenset({".der", ".cer", ".crt", ".p8", ".pk8", ".key"})


@dataclass(slots=True)
class ScanOptions:
    include_tests: bool = False
    excludes: list[str] = field(default_factory=list)
    use_gitignore: bool = True
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    min_confidence: Confidence = Confidence.LOW


@dataclass(slots=True)
class ScanResult:
    roots: list[str]
    options: ScanOptions
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_by_kind: Counter[str] = field(default_factory=Counter)
    skipped: dict[str, int] = field(default_factory=dict)
    suppressed: int = 0
    files_suppressed: int = 0
    parse_errors: list[tuple[str, str]] = field(default_factory=list)
    duration_s: float = 0.0


def scan(paths: list[str], options: ScanOptions | None = None) -> ScanResult:
    options = options or ScanOptions()
    result = ScanResult(roots=list(paths), options=options)
    started = time.perf_counter()
    for raw in paths:
        root = Path(raw)
        if root.is_file():
            # An explicitly named file is always scanned; unknown names are read as config text.
            kind = classify_file(root.name) or "config"
            display = root.name if root.is_absolute() else Path(raw).as_posix()
            candidate = Candidate(root, root.name, kind, is_test_path(root.as_posix()))
            _scan_candidate(candidate, display, result)
            continue
        for candidate in walk(
            root,
            include_tests=options.include_tests,
            excludes=options.excludes,
            use_gitignore=options.use_gitignore,
            skipped=result.skipped,
        ):
            _scan_candidate(candidate, _display_path(raw, candidate.rel), result)
    floor = CONFIDENCE_RANK[options.min_confidence]
    result.findings = [f for f in result.findings if CONFIDENCE_RANK[f.confidence] >= floor]
    result.findings.sort(key=lambda f: (f.path, f.line, f.column or 0, f.rule_id))
    result.duration_s = time.perf_counter() - started
    return result


def _display_path(root_arg: str, rel: str) -> str:
    """Paths relative to the working directory when the root was given relatively.

    Absolute roots give root-relative paths, so reports never embed local
    directory layouts.
    """
    if os.path.isabs(root_arg):
        return rel
    joined = os.path.normpath(os.path.join(root_arg, rel))
    return Path(joined).as_posix()


def _scan_candidate(candidate: Candidate, display: str, result: ScanResult) -> None:
    options = result.options
    try:
        size = candidate.path.stat().st_size
        if size > options.max_file_size:
            result.skipped["too-large"] = result.skipped.get("too-large", 0) + 1
            return
        data = candidate.path.read_bytes()
    except OSError:
        result.skipped["unreadable"] = result.skipped.get("unreadable", 0) + 1
        return

    binary = b"\x00" in data[:8192]
    ctx_text = "" if binary else data.decode("utf-8", errors="replace").lstrip("﻿")
    ctx = FileContext(
        path=display,
        text=ctx_text,
        language=candidate.kind,
        in_tests=candidate.in_tests,
    )
    if binary:
        if candidate.kind != "key" or candidate.path.suffix.lower() not in BINARY_KEY_EXTS:
            result.skipped["binary"] = result.skipped.get("binary", 0) + 1
            return
        keys.detect_der(ctx, data)
    else:
        if candidate.kind == "javascript" and _looks_minified(ctx.lines):
            result.skipped["minified"] = result.skipped.get("minified", 0) + 1
            return
        if file_is_suppressed(ctx.lines):
            result.files_suppressed += 1
            return
        for detector in DETECTORS[candidate.kind]:
            detector(ctx)

    result.files_scanned += 1
    result.files_by_kind[candidate.kind] += 1
    if ctx.parse_error:
        result.parse_errors.append((display, ctx.parse_error))

    kept = []
    for finding in ctx.findings:
        if not binary and line_is_suppressed(ctx.lines, finding.line):
            result.suppressed += 1
        else:
            kept.append(finding)
    result.findings.extend(dedupe(kept))


def _looks_minified(lines: list[str]) -> bool:
    """Bundled or minified JavaScript is vendored code; skip it like node_modules."""
    return any(len(line) > MINIFIED_LINE for line in lines)


def _rank(f: Finding) -> tuple[int, int, int]:
    return (
        CONFIDENCE_RANK[f.confidence],
        0 if f.rule_id in GENERIC_RULES else 1,
        -(f.column or 0),
    )


_EC_SPECIFIC = frozenset({"ecdsa", "ecdh"})
_EC_FAMILIES = _EC_SPECIFIC | {"ec"}


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per (line, family, usage); drop 'unknown' when the line says more.

    Several rules often describe the same fact (an SSH public key line is both
    an OpenSSH key and an "ssh-rsa" identifier). The most specific, most
    confident one is kept.
    """
    best: dict[tuple[str, int, str, str], Finding] = {}
    for f in findings:
        key = (f.path, f.line, f.family, str(f.usage))
        current = best.get(key)
        if current is None or _rank(f) > _rank(current):
            best[key] = f
    known: set[tuple[str, int, str]] = set()
    for f in best.values():
        if f.usage != Usage.UNKNOWN:
            known.add((f.path, f.line, f.family))
            if f.family in _EC_SPECIFIC:
                # ecdsa.GenerateKey(elliptic.P256(), ...) is one ECDSA key, not
                # an ECDSA key plus a stray curve.
                known.add((f.path, f.line, "ec"))
    out = [
        f
        for f in best.values()
        if f.usage != Usage.UNKNOWN or (f.path, f.line, f.family) not in known
    ]
    # The curve often sits in a dropped finding: ec.generate_private_key(ec.SECP256R1())
    # keeps the key generation, createECDH('prime256v1') the ECDH call.
    curves: dict[tuple[str, int], str] = {}
    for f in findings:
        if f.curve and f.family in _EC_FAMILIES:
            curves.setdefault((f.path, f.line), f.curve)
    for f in out:
        if not f.curve and f.family in _EC_FAMILIES and (f.path, f.line) in curves:
            f.extra["curve"] = curves[(f.path, f.line)]
    out.sort(key=lambda f: (f.line, f.column or 0))
    return out

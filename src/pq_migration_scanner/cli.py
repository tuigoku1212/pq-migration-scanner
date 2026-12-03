"""Command-line interface: ``pqscan [PATH ...]``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from pq_migration_scanner import __version__
from pq_migration_scanner.models import SEVERITY_RANK, Confidence, Severity, Status
from pq_migration_scanner.rules import RULES
from pq_migration_scanner.scanner import DEFAULT_MAX_FILE_SIZE, ScanOptions, ScanResult, scan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

FAIL_ON = ("high", "medium", "low", "never")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqscan",
        description=(
            "Inventory quantum-vulnerable public-key cryptography (RSA, ECDSA, ECDH, "
            "EdDSA, X25519, DSA, DH) in a source tree, to plan the move to ML-KEM "
            "and ML-DSA."
        ),
        epilog=(
            "Exit codes: 0 = no finding at or above --fail-on, 1 = at least one, "
            "2 = usage error. Suppress a line with a 'pqscan: ignore' comment."
        ),
    )
    parser.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif", "cbom"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="never",
        help="exit 1 if a quantum-vulnerable finding has this severity or higher "
        "(high = key exchange/encryption, medium = signatures, low = usage unknown)",
    )
    parser.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default="low",
        help="drop findings below this confidence (default: low, keep everything)",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="also scan test code and fixtures (tests/, testdata/, *_test.go, *.spec.ts, ...)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="gitignore-style pattern to skip (repeatable)",
    )
    parser.add_argument("--no-gitignore", action="store_true", help="do not read .gitignore files")
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=DEFAULT_MAX_FILE_SIZE,
        metavar="BYTES",
        help=f"skip larger files (default: {DEFAULT_MAX_FILE_SIZE})",
    )
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def should_fail(result: ScanResult, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = SEVERITY_RANK[Severity(fail_on)]
    return any(
        f.status == Status.VULNERABLE and SEVERITY_RANK[f.severity] >= threshold
        for f in result.findings
    )


def _list_rules() -> str:
    width = max(len(r) for r in RULES)
    lines = [f"{rule.id:<{width}}  {rule.title}" for rule in RULES.values()]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        sys.stdout.write(_list_rules())
        return EXIT_OK

    missing = [p for p in args.paths if not Path(p).exists()]
    if missing:
        parser.error(f"path not found: {', '.join(missing)}")
    if args.max_file_size <= 0:
        parser.error("--max-file-size must be positive")

    options = ScanOptions(
        include_tests=args.include_tests,
        excludes=args.exclude,
        use_gitignore=not args.no_gitignore,
        max_file_size=args.max_file_size,
        min_confidence=Confidence(args.min_confidence),
    )
    result = scan(args.paths, options)

    if args.format == "json":
        from pq_migration_scanner.report.json_report import render_json

        report = render_json(result)
    elif args.format == "sarif":
        from pq_migration_scanner.report.sarif import render_sarif

        report = render_sarif(result)
    elif args.format == "cbom":
        from pq_migration_scanner.report.cbom import render_cbom

        report = render_cbom(result)
    else:
        from pq_migration_scanner.report.text import render_text

        color = (
            not args.no_color
            and args.output is None
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
        )
        report = render_text(result, color=color)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return EXIT_FINDINGS if should_fail(result, args.fail_on) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

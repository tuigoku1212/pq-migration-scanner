from __future__ import annotations

import re
from pathlib import Path

import pytest

from pq_migration_scanner.scanner import ScanOptions, ScanResult, scan

FIXTURES = Path(__file__).parent / "fixtures"
EXPECT = re.compile(r"expect:\s*(.+?)\s*$")

Expectation = tuple[int, str, str, str]


def expectations(path: Path) -> set[Expectation]:
    """Read ``expect: rule family usage[; ...]`` annotations from a fixture file."""
    expected: set[Expectation] = set()
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = EXPECT.search(line)
        if not m:
            continue
        for item in m.group(1).removesuffix("-->").split(";"):
            rule, family, usage = item.split()
            expected.add((line_no, rule, family, usage))
    return expected


def observed(result: ScanResult, name: str) -> set[Expectation]:
    return {
        (f.line, f.rule_id, f.family, str(f.usage))
        for f in result.findings
        if Path(f.path).name == name
    }


def run_scan(*paths: Path | str, **options: object) -> ScanResult:
    return scan([str(p) for p in paths], ScanOptions(**options))  # type: ignore[arg-type]


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES

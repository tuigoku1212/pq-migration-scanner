"""Terminal report: what to migrate first, then where, then how."""

from __future__ import annotations

import textwrap
from itertools import groupby

from pq_migration_scanner.models import (
    FAMILY_LABELS,
    FAMILY_SHORT,
    SEVERITY_RANK,
    USAGE_LABELS,
    Finding,
    Severity,
    Status,
    Usage,
)
from pq_migration_scanner.report import TOOL_NAME, __version__, summarize
from pq_migration_scanner.rules import HINTS, hint_for
from pq_migration_scanner.scanner import ScanResult

_COLORS = {
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[32m",
}
_DIM = "\033[2m"
_BOLD = "\033[1m"
_RESET = "\033[0m"

_HINT_TITLES = {
    "key-exchange": "Key exchange",
    "rsa-encryption": "RSA encryption",
    "tls": "TLS key exchange",
    "go-curve-preferences": "Go CurvePreferences",
    "signature": "Signatures",
    "unknown": "Usage not determined",
    "jose": "JWT / JOSE",
    "ssh": "SSH",
    "pq-ready": "Already post-quantum",
    "pq-disabled": "Post-quantum switched off",
}


class _Style:
    def __init__(self, color: bool) -> None:
        self.color = color

    def sev(self, severity: Severity, text: str) -> str:
        return f"{_COLORS[severity]}{text}{_RESET}" if self.color else text

    def dim(self, text: str) -> str:
        return f"{_DIM}{text}{_RESET}" if self.color else text

    def bold(self, text: str) -> str:
        return f"{_BOLD}{text}{_RESET}" if self.color else text


def render_text(result: ScanResult, *, color: bool = False) -> str:
    st = _Style(color)
    s = summarize(result)
    out: list[str] = []
    kinds = ", ".join(f"{k} {n}" for k, n in s["files_by_kind"].items()) or "none"
    scope = "tests included" if result.options.include_tests else "tests excluded"
    out.append(st.bold(f"{TOOL_NAME} {__version__}"))
    out.append(
        st.dim(
            f"scanned {s['files_scanned']} files under {', '.join(result.roots)} ({kinds}; {scope})"
        )
    )
    out.append("")

    vulnerable = [f for f in result.findings if f.status == Status.VULNERABLE]
    pq_ready = [f for f in result.findings if f.status == Status.PQ_READY]

    if not vulnerable:
        out.append("No quantum-vulnerable public-key cryptography found.")
    else:
        out.append(
            st.bold(
                f"Quantum-vulnerable public-key crypto: {_plural(len(vulnerable), 'location')} "
                f"in {_plural(s['files_with_findings'], 'file')}"
            )
        )
        for sev, usage in (
            (Severity.HIGH, Usage.KEY_EXCHANGE),
            (Severity.MEDIUM, Usage.SIGNATURE),
            (Severity.LOW, Usage.UNKNOWN),
        ):
            n = s["by_usage"].get(str(usage), 0)
            note = "  <- harvest now, decrypt later" if usage == Usage.KEY_EXCHANGE and n else ""
            out.append(f"  {st.sev(sev, f'{sev:<7}')} {USAGE_LABELS[usage]:<28}{n:>6}{note}")
        if result.options.include_tests:
            out.append(st.dim(f"  of which in test code: {s['in_tests']}"))
        out.append("")
        out.extend(_family_table(s["by_family_usage"]))
    if pq_ready:
        out.append("")
        out.append(st.sev(Severity.INFO, f"Already post-quantum or hybrid: {len(pq_ready)}"))
    extras = []
    if result.suppressed:
        extras.append(f"{result.suppressed} suppressed inline")
    if result.files_suppressed:
        extras.append(f"{result.files_suppressed} files with pqscan: ignore-file")
    if result.parse_errors:
        extras.append(f"{len(result.parse_errors)} Python files could not be parsed")
    if extras:
        out.append(st.dim("(" + "; ".join(extras) + ")"))

    if result.findings:
        out.append("")
        out.append(st.bold("Locations"))
        ordered = sorted(
            result.findings, key=lambda f: (f.path, -SEVERITY_RANK[f.severity], f.line)
        )
        for path, group in groupby(ordered, key=lambda f: f.path):
            out.append(f"  {path}")
            for f in sorted(group, key=lambda f: f.line):
                out.extend(_finding_lines(f, st))

        out.append("")
        out.append(st.bold("Migration notes"))
        used = sorted({hint_for(f)[0] for f in result.findings}, key=list(HINTS).index)
        for hint_id in used:
            wrapped = textwrap.wrap(HINTS[hint_id], width=92)
            out.append(f"  {_HINT_TITLES[hint_id]}:")
            out.extend(f"    {line}" for line in wrapped)
        out.append("")
        out.append(
            st.dim(
                "Severity ranks migration urgency, not exploitability. Using RSA or "
                "elliptic-curve crypto today is normal; this is an inventory."
            )
        )
    return "\n".join(out) + "\n"


def _family_table(by_family_usage: dict[str, dict[str, int]]) -> list[str]:
    header = f"  {'family':<34}{'key-exch':>9}{'signature':>10}{'unknown':>9}{'total':>7}"
    rows = [header]
    ordered = sorted(by_family_usage.items(), key=lambda kv: -sum(kv[1].values()))
    for family, counts in ordered:
        kx = counts.get("key-exchange", 0)
        sig = counts.get("signature", 0)
        unk = counts.get("unknown", 0)
        label = FAMILY_LABELS.get(family, family)
        rows.append(f"  {label:<34}{kx:>9}{sig:>10}{unk:>9}{kx + sig + unk:>7}")
    return rows


def _finding_lines(f: Finding, st: _Style) -> list[str]:
    where = f"{f.line}:{f.column}" if f.column else f"{f.line}"
    sev = st.sev(f.severity, f"{f.severity:<6}")
    family = FAMILY_SHORT.get(f.family, f.family)
    if f.curve:
        family = f"{family} {f.curve}"
    tags = f"[{f.rule_id}, {f.confidence} confidence{', test' if f.in_tests else ''}]"
    return [
        f"    {where:<9} {sev} {family:<16} {f.message}  {st.dim(tags)}",
        f"    {'':<9} {st.dim('| ' + f.snippet)}",
    ]


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"

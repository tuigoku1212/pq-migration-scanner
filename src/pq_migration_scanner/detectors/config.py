"""Configuration files: JWK/JWKS, JOSE algorithms, TLS and SSH algorithm lists, GODEBUG.

Line-based. Covers JSON, YAML, TOML, INI-style, .env, nginx/Apache/OpenSSL
configs, Caddyfiles and sshd_config/ssh_config. A token only counts when it is
an exact algorithm identifier; ambiguous ones (curve names, Ed25519) also
need a keyword on the same line (curves/groups, alg).
"""

from __future__ import annotations

import re

from pq_migration_scanner.detectors.common import (
    HIGH,
    FileContext,
    K,
    detect_jwks,
    scan_tokens,
)
from pq_migration_scanner.textutil import LineIndex

MAX_LINE = 20_000
GODEBUG_PQ_OFF = re.compile(r"\btls(?:mlkem|kyber)\s*=\s*0\b")
# Free-text settings mention algorithms without configuring them.
PROSE_KEY = re.compile(
    r"""^\s*-?\s*["']?(?:description|summary|title|help|comment|message|text|label|keywords?)"""
    r"""["']?\s*[:=]""",
    re.IGNORECASE,
)


_XML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def _blank_xml_comments(text: str) -> str:
    """Replace <!-- ... --> with spaces, keeping line breaks so line numbers hold."""
    if "<!--" not in text:
        return text
    return _XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)


def detect(ctx: FileContext) -> None:
    index = LineIndex(ctx.text)
    consumed = detect_jwks(ctx, ctx.text, index)
    for line_no, raw in enumerate(_blank_xml_comments(ctx.text).splitlines(), 1):
        if len(raw) > MAX_LINE:
            continue
        line = strip_comment(raw)
        if not line.strip():
            continue
        check_godebug(ctx, line, line_no)
        if PROSE_KEY.match(line):
            continue
        for hit in scan_tokens(line, line, jose=line_no not in consumed):
            ctx.add_hit(hit, line_no, hit.start + 1)


_COMMENT_START = ("#", ";", "//", "!")
_TRAILING_COMMENT = re.compile(r"\s(?:#|//).*$")


def strip_comment(line: str) -> str:
    """Drop comment lines and trailing comments: commented-out settings are not in use."""
    if line.lstrip().startswith(_COMMENT_START):
        return ""
    return _TRAILING_COMMENT.sub("", line)


def check_godebug(ctx: FileContext, line: str, line_no: int) -> None:
    m = GODEBUG_PQ_OFF.search(line)
    if m:
        ctx.add(
            "pq.disabled",
            "unspecified",
            K,
            HIGH,
            line_no,
            m.start() + 1,
            f"hybrid post-quantum TLS key exchange disabled ({m.group()})",
        )

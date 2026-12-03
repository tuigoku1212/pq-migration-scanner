"""Text helpers shared by the detectors: positions, snippets, redaction, lexing."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

SNIPPET_MAX = 160
REDACTED = "<redacted>"

# Anything that looks like encoded key material is replaced before a snippet
# leaves the scanner. Three shapes are covered:
#   * long base64/base64url runs (PEM body lines, JWK "n"/"x" values, SSH blobs)
#   * long hex runs (raw keys, fingerprints)
#   * shorter base64 runs that end in "=" padding
# A run must mix upper case, lower case and digits to count as base64, so
# identifiers such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 or
# diffie-hellman-group-exchange-sha256 stay readable.
_B64_LONG = re.compile(r"[A-Za-z0-9+/_\-]{40,}={0,2}")
_B64_PADDED = re.compile(r"[A-Za-z0-9+/]{16,}={1,2}")
_HEX_LONG = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,}(?![0-9A-Za-z])")


def _mixed(token: str) -> bool:
    return (
        any(c.isupper() for c in token)
        and any(c.islower() for c in token)
        and any(c.isdigit() for c in token)
    )


def redact(text: str) -> str:
    text = _HEX_LONG.sub(REDACTED, text)
    text = _B64_LONG.sub(lambda m: REDACTED if _mixed(m.group()) else m.group(), text)
    text = _B64_PADDED.sub(lambda m: REDACTED if _mixed(m.group()) else m.group(), text)
    return text


def make_snippet(line: str, limit: int = SNIPPET_MAX) -> str:
    """One trimmed, redacted line of source."""
    text = redact(" ".join(line.strip().split()))
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


class LineIndex:
    """Maps character offsets in a text to 1-based (line, column) pairs."""

    def __init__(self, text: str) -> None:
        self._starts = [0]
        for match in re.finditer("\n", text):
            self._starts.append(match.end())

    def position(self, offset: int) -> tuple[int, int]:
        line_idx = bisect.bisect_right(self._starts, offset) - 1
        return line_idx + 1, offset - self._starts[line_idx] + 1


# ---------------------------------------------------------------------------
# Suppression comments
# ---------------------------------------------------------------------------

_IGNORE_LINE = re.compile(r"pqscan:\s*ignore(?![-\w])")
_IGNORE_NEXT = re.compile(r"pqscan:\s*ignore-next-line\b")
_IGNORE_FILE = re.compile(r"pqscan:\s*ignore-file\b")


def file_is_suppressed(lines: list[str]) -> bool:
    """`pqscan: ignore-file` in the first ten lines skips the whole file."""
    return any(_IGNORE_FILE.search(line) for line in lines[:10])


def line_is_suppressed(lines: list[str], line_no: int) -> bool:
    """`pqscan: ignore` on the line itself, or `pqscan: ignore-next-line` just above."""
    if 1 <= line_no <= len(lines) and _IGNORE_LINE.search(lines[line_no - 1]):
        return True
    return 2 <= line_no <= len(lines) + 1 and bool(_IGNORE_NEXT.search(lines[line_no - 2]))


# ---------------------------------------------------------------------------
# A small lexer for C-like languages (JavaScript/TypeScript, Go, Java)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StringLiteral:
    start: int  # offset of the opening quote
    end: int  # offset just past the closing quote
    value: str  # raw content between the quotes (escapes are not decoded)


@dataclass(frozen=True, slots=True)
class Lexed:
    code: str  # comments blanked out; strings kept
    code_nostr: str  # comments and string contents blanked out
    strings: list[StringLiteral]
    string_starts: list[int]

    def in_string(self, offset: int) -> bool:
        """True if ``offset`` falls inside a string literal (quotes included)."""
        i = bisect.bisect_right(self.string_starts, offset) - 1
        return i >= 0 and offset < self.strings[i].end


def lex_c_like(
    src: str,
    quotes: str = "\"'`",
    multiline_quotes: str = "`",
    raw_quotes: str = "",
) -> Lexed:
    """Blank out comments (keeping offsets and newlines) and collect string literals.

    ``raw_quotes`` lists delimiters whose strings have no escape sequences (Go
    raw strings). Deliberately simple: no regex-literal detection for
    JavaScript. Single-line strings stop at the end of the line, so one
    mis-lexed quote cannot swallow the rest of a file.
    """
    n = len(src)
    code = list(src)
    nostr = list(src)
    strings: list[StringLiteral] = []
    i = 0

    def blank(buf: list[str], a: int, b: int) -> None:
        for k in range(a, b):
            if buf[k] != "\n":
                buf[k] = " "

    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
            blank(code, i, j)
            blank(nostr, i, j)
            i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            blank(code, i, j)
            blank(nostr, i, j)
            i = j
        elif c in quotes:
            raw = c in raw_quotes
            j = i + 1
            while j < n:
                d = src[j]
                if d == "\\" and not raw:
                    j += 2
                    continue
                if d == c:
                    break
                if d == "\n" and c not in multiline_quotes:
                    break
                j += 1
            end = min(j + 1, n) if j < n and src[j] == c else j
            content_end = end - 1 if end > i + 1 and src[end - 1] == c else end
            strings.append(StringLiteral(i, end, src[i + 1 : content_end]))
            blank(nostr, i + 1, content_end)
            i = max(end, i + 1)
        else:
            i += 1
    return Lexed("".join(code), "".join(nostr), strings, [s.start for s in strings])

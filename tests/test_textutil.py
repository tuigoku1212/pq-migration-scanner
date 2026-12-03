from __future__ import annotations

import pytest

from pq_migration_scanner.textutil import (
    LineIndex,
    lex_c_like,
    line_is_suppressed,
    make_snippet,
    redact,
)


@pytest.mark.parametrize(
    "secret",
    [
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",  # PEM body line
        "AAAAB3NzaC1yc2EAAAADAQABAAABAQDfakefakefake0123456789",  # SSH blob
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4",  # JWK "n"
        "a3f1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0e1f2",  # hex
        "c2VjcmV0S2V5MTIzNDU2Nzg=",  # short padded base64
    ],
)
def test_redact_removes_encoded_material(secret: str) -> None:
    out = redact(f'key = "{secret}"')
    assert secret not in out
    assert "<redacted>" in out


@pytest.mark.parametrize(
    "keep",
    [
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "diffie-hellman-group-exchange-sha256",
        "sntrup761x25519-sha512@openssh.com",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
    ],
)
def test_redact_keeps_identifiers(keep: str) -> None:
    assert redact(keep) == keep


def test_snippet_is_one_trimmed_line() -> None:
    snippet = make_snippet("    x =   1  " + "y" * 300)
    assert snippet.startswith("x = 1 ")
    assert len(snippet) == 160
    assert snippet.endswith("...")


def test_line_index() -> None:
    index = LineIndex("ab\ncd\n\nef")
    assert index.position(0) == (1, 1)
    assert index.position(4) == (2, 2)
    assert index.position(7) == (4, 1)


def test_suppression_variants() -> None:
    lines = [
        "a = 1  # pqscan: ignore",
        "# pqscan: ignore-next-line",
        "b = 2",
        "c = 3  # pqscan: ignore-file is not a line suppression",
        "d = 4",
    ]
    assert line_is_suppressed(lines, 1)
    assert not line_is_suppressed(lines, 2)
    assert line_is_suppressed(lines, 3)
    assert not line_is_suppressed(lines, 4)
    assert not line_is_suppressed(lines, 5)


def test_lexer_blanks_comments_and_keeps_offsets() -> None:
    src = 'a := "x // y" // tail\n/* block\ncomment */ b := `raw\\n`'
    lexed = lex_c_like(src, raw_quotes="`")
    assert len(lexed.code) == len(src)
    assert "tail" not in lexed.code
    assert "block" not in lexed.code
    assert [s.value for s in lexed.strings] == ["x // y", "raw\\n"]
    assert "x // y" not in lexed.code_nostr
    assert lexed.in_string(src.index("x // y"))
    assert not lexed.in_string(src.index("a :="))


def test_lexer_single_line_strings_stop_at_newline() -> None:
    lexed = lex_c_like("const a = 'unterminated\nconst b = createECDH()\n")
    assert "createECDH" in lexed.code_nostr

"""Key files: PEM blocks, DER certificates and OpenSSH public keys.

Runs on key files and on every source/config file (keys embedded in test
data or string constants count too). Only the key *type* is reported. The
snippet for a PEM block is a neutral label such as "PEM block: EC PRIVATE KEY",
and SSH key blobs are replaced by "<key redacted>".
"""

from __future__ import annotations

import base64
import binascii
import re

from pq_migration_scanner import der
from pq_migration_scanner.detectors.common import (
    HIGH,
    MED,
    SSH_ALGS,
    FileContext,
    K,
    S,
    U,
    curve_name,
)
from pq_migration_scanner.models import Confidence, Usage
from pq_migration_scanner.textutil import LineIndex

DASHES = "-" * 5
_PEM_BEGIN = re.compile(r"-{5}BEGIN ([A-Z0-9. ]+?)-{5}")
_SSH2_BEGIN = re.compile(r"-{4} BEGIN SSH2 PUBLIC KEY -{4}")
_SSH2_END = "-" * 4 + " END SSH2 PUBLIC KEY " + "-" * 4

_SSH_KEY_TYPES = sorted((name for name, (_, use) in SSH_ALGS.items() if use == S), key=len)
_SSH_PUB = re.compile(
    r"(?<![\w-])("
    + "|".join(re.escape(t) for t in reversed(_SSH_KEY_TYPES))
    + r")\s+(AAAA[A-Za-z0-9+/]{12,}={0,3})"
)

# label -> (kind, family, usage, description)
_FIXED: dict[str, tuple[str, Usage, str]] = {
    "RSA PRIVATE KEY": ("rsa", U, "RSA private key (PKCS#1 PEM)"),
    "RSA PUBLIC KEY": ("rsa", U, "RSA public key (PKCS#1 PEM)"),
    "DSA PRIVATE KEY": ("dsa", S, "DSA private key (PEM)"),
    "DH PARAMETERS": ("dh", K, "Diffie-Hellman parameters (PEM)"),
    "X9.42 DH PARAMETERS": ("dh", K, "Diffie-Hellman parameters (X9.42 PEM)"),
    "EC PARAMETERS": ("ec", U, "EC domain parameters (PEM)"),
}
_UNDETERMINED: dict[str, str] = {
    "ENCRYPTED PRIVATE KEY": "encrypted private key (PKCS#8; algorithm not visible)",
    "PGP PUBLIC KEY BLOCK": "OpenPGP public key block (algorithm not parsed)",
    "PGP PRIVATE KEY BLOCK": "OpenPGP private key block (algorithm not parsed)",
}
_CERT_LABELS = {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}
_CSR_LABELS = {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}

_LINE_QUOTES = re.compile(r"""^\s*(?:[bBrRuU]{0,2}['"`]+)?\s*|['"`]\s*[+,;)\]]*\s*$""")
# Comment leaders in front of each body line, e.g. a key quoted in a JSDoc
# example (" * MIIB...") or a "#"-commented block. Base64 has no spaces, so
# requiring whitespace after the leader cannot eat body characters.
_LINE_COMMENT = re.compile(r"^\s*(?:\*|//|#|;|--)\s+")
_COMMENT_BEFORE = re.compile(r"[ \t]*(?:\*|//|#|;|--|/\*)")
_B64_LINE = re.compile(r"[A-Za-z0-9+/=]+")


def _pem_base64(text: str, start: int, end_marker: str) -> str:
    """The base64 body of a PEM block, tolerating code-string and comment wrapping."""
    end = text.find(end_marker, start)
    if end == -1 or end - start > 200_000:
        return ""
    chunk = text[start:end].replace("\\n", "\n").replace("\\r", "")
    parts = []
    for raw in chunk.splitlines():
        line = _LINE_QUOTES.sub("", _LINE_COMMENT.sub("", raw).strip())
        if not line or ":" in line or not line.strip("+"):
            # blank, an RFC 1421 header such as Proc-Type, or the "+" left over
            # from string concatenation ('...\n' +)
            continue
        if _B64_LINE.fullmatch(line):
            parts.append(line)
    return "".join(parts)


def _pem_body(text: str, start: int, end_marker: str) -> bytes:
    data = _pem_base64(text, start, end_marker)
    if not data:
        return b""
    try:
        return base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _from_oid(
    parsed: tuple[str, str | None] | None, *, certificate: bool
) -> tuple[str, Usage, str, str] | None:
    """(family, usage, display name, curve) for a parsed AlgorithmIdentifier."""
    if parsed is None:
        return None
    described = der.describe_oid(*parsed)
    if described is None:
        return None
    family, usage_hint, name = described
    curve = der.CURVE_OIDS.get(parsed[1] or "", "")
    if usage_hint:
        usage = Usage(usage_hint)
    elif certificate:
        usage = S  # a certificate's key authenticates its subject
    else:
        usage = U
    if certificate and family == "ec":
        family = "ecdsa"
    return family, usage, name, curve


def detect_text(ctx: FileContext) -> None:
    text = ctx.text
    if "BEGIN" not in text and "AAAA" not in text:
        return
    index = LineIndex(text)
    for m in _PEM_BEGIN.finditer(text):
        _pem_block(ctx, index, m.group(1).strip(), m.start(), m.end())
    for m in _SSH2_BEGIN.finditer(text):
        _ssh2_block(ctx, index, m.start(), m.end())
    for m in _SSH_PUB.finditer(text):
        _ssh_public_key(ctx, index, m)


def _pem_block(ctx: FileContext, index: LineIndex, label: str, start: int, end: int) -> None:
    line, col = index.position(start)
    snippet = f"PEM block: {label}"
    end_marker = f"{DASHES}END {label}{DASHES}"
    line_start = ctx.text.rfind("\n", 0, start) + 1
    in_comment = ctx.language not in ("key", "config") and bool(
        _COMMENT_BEFORE.match(ctx.text[line_start:start])
    )

    # In source code a bare header such as "-----BEGIN PUBLIC KEY-----" with no
    # body is a format check or a template, not a key. Only labels that name an
    # algorithm still say something; those are kept at medium confidence.
    header_only = ctx.language not in ("key", "config") and not _pem_base64(
        ctx.text, end, end_marker
    )

    def add(
        rule: str, family: str, usage: Usage, conf: Confidence, message: str, curve: str = ""
    ) -> None:
        if in_comment:
            message += "; inside a code comment, probably a documentation example"
        ctx.add(rule, family, usage, conf, line, col, message, snippet=snippet, curve=curve)

    if header_only:
        if label in _FIXED or label == "EC PRIVATE KEY":
            family, usage, message = _FIXED.get(label, ("ec", U, "EC private key (SEC 1 PEM)"))
            add("key.pem", family, usage, MED, f"{message} header without a key body")
        return
    if label in _FIXED:
        family, usage, message = _FIXED[label]
        if label == "EC PARAMETERS":
            curve_oid = der.ec_parameters_curve(_pem_body(ctx.text, end, end_marker))
            curve = der.CURVE_OIDS.get(curve_oid or "", "")
            if curve:
                message = f"EC domain parameters {curve} (PEM)"
            add("key.pem", family, usage, MED, message, curve)
        else:
            add("key.pem", family, usage, HIGH, message)
        return
    if label in _UNDETERMINED:
        add("key.pem", "unspecified", U, MED, _UNDETERMINED[label])
        return
    if label == "EC PRIVATE KEY":
        curve = der.ec_private_key_curve(_pem_body(ctx.text, end, end_marker))
        name = der.CURVE_OIDS.get(curve or "", "")
        message = f"EC private key {name} (SEC 1 PEM)".replace("  ", " ")
        add("key.pem", "ec", U, HIGH, message, name)
        return
    if label == "OPENSSH PRIVATE KEY":
        key_type = der.openssh_private_key_type(_pem_body(ctx.text, end, end_marker))
        if key_type in SSH_ALGS:
            family = SSH_ALGS[key_type][0]
            message = f"OpenSSH private key ({key_type})"
            add("key.pem", family, S, HIGH, message, curve_name(key_type))
        else:
            add("key.pem", "unspecified", S, MED, "OpenSSH private key (type not determined)")
        return
    if label in ("PRIVATE KEY", "PUBLIC KEY"):
        body = _pem_body(ctx.text, end, end_marker)
        parse = der.pkcs8_algorithm if label == "PRIVATE KEY" else der.spki_algorithm
        kind = "private" if label == "PRIVATE KEY" else "public"
        fmt = "PKCS#8" if label == "PRIVATE KEY" else "SubjectPublicKeyInfo"
        found = _from_oid(parse(body), certificate=False)
        if found:
            family, usage, name, curve = found
            add("key.pem", family, usage, HIGH, f"{name} {kind} key ({fmt} PEM)", curve)
        else:
            add("key.pem", "unspecified", U, MED, f"{kind} key ({fmt} PEM; algorithm not parsed)")
        return
    if label in _CERT_LABELS or label in _CSR_LABELS:
        body = _pem_body(ctx.text, end, end_marker)
        is_cert = label in _CERT_LABELS
        parsed = der.certificate_algorithm(body) if is_cert else der.csr_algorithm(body)
        what = "X.509 certificate" if is_cert else "certificate request"
        found = _from_oid(parsed, certificate=True)
        if found:
            family, usage, name, curve = found
            add("key.certificate", family, usage, HIGH, f"{what} with {name} public key", curve)
        else:
            add(
                "key.certificate",
                "unspecified",
                S,
                MED,
                f"{what} (public key algorithm not determined)",
            )


def _ssh2_block(ctx: FileContext, index: LineIndex, start: int, end: int) -> None:
    line, col = index.position(start)
    stop = ctx.text.find(_SSH2_END, end)
    body_lines = []
    if stop != -1:
        continuation = False
        for raw in ctx.text[end:stop].splitlines():
            s = raw.strip()
            if continuation or ":" in s:
                continuation = s.endswith("\\")
                continue
            if _B64_LINE.fullmatch(s):
                body_lines.append(s)
    data = "".join(body_lines)
    key_type = None
    if data:
        try:
            blob = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
            key_type = der.ssh_blob_key_type(blob)
        except (binascii.Error, ValueError):
            key_type = None
    snippet = "SSH2 public key block"
    if key_type in SSH_ALGS:
        family = SSH_ALGS[key_type][0]
        ctx.add(
            "key.openssh-public",
            family,
            S,
            HIGH,
            line,
            col,
            f"SSH2 (RFC 4716) public key ({key_type})",
            snippet=snippet,
            curve=curve_name(key_type),
        )
    else:
        ctx.add(
            "key.openssh-public",
            "unspecified",
            S,
            MED,
            line,
            col,
            "SSH2 (RFC 4716) public key (type not determined)",
            snippet=snippet,
        )


def _ssh_public_key(ctx: FileContext, index: LineIndex, m: re.Match[str]) -> None:
    key_type = m.group(1)
    family = SSH_ALGS[key_type][0]
    blob_b64 = m.group(2)
    try:
        blob = base64.b64decode(blob_b64 + "=" * (-len(blob_b64) % 4))
        confirmed = der.ssh_blob_key_type(blob) == key_type
    except (binascii.Error, ValueError):
        confirmed = False
    line, col = index.position(m.start())
    ctx.add(
        "key.openssh-public",
        family,
        S,
        HIGH if confirmed else MED,
        line,
        col,
        f"OpenSSH public key ({key_type})",
        snippet=f"{key_type} <key redacted>",
        curve=curve_name(key_type),
    )


def detect_der(ctx: FileContext, data: bytes) -> None:
    """Binary .der/.cer/.crt/.p8 files: certificate, CSR, PKCS#8 or SPKI."""
    attempts = (
        (der.certificate_algorithm, True, "key.certificate", "DER X.509 certificate"),
        (der.csr_algorithm, True, "key.certificate", "DER certificate request"),
        (der.pkcs8_algorithm, False, "key.pem", "DER private key (PKCS#8)"),
        (der.spki_algorithm, False, "key.pem", "DER public key (SubjectPublicKeyInfo)"),
    )
    for parse, is_cert, rule, what in attempts:
        found = _from_oid(parse(data), certificate=is_cert)
        if found:
            family, usage, name, curve = found
            message = f"{what}: {name}"
            ctx.add(rule, family, usage, HIGH, 1, None, message, snippet=what, curve=curve)
            return

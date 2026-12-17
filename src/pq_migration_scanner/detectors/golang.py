# pqscan: ignore-file  -- API tables for the Go detector, not crypto use
"""Go detector: imports, package-qualified identifiers and string literals.

Each import of a public-key package is resolved to its local name (aliases
included), and ``name.Ident`` references are classified per package. A
package that is imported but only used through types the tables do not
classify yields one ``go.import`` finding at the import line.

crypto/tls gets extra care: since Go 1.24 the default key exchange includes
the hybrid X25519MLKEM768, so an explicit ``CurvePreferences`` list without
it is reported as an opt-out, and a list with it as already migrated.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from pq_migration_scanner.detectors.common import (
    HIGH,
    JOSE_ALGS,
    JOSE_CURVES,
    LOW,
    MED,
    FileContext,
    K,
    S,
    U,
    curve_hit,
    curve_name,
    detect_jwks,
    literal_context,
    member_curve_hits,
    string_literal_hits,
)
from pq_migration_scanner.detectors.config import check_godebug
from pq_migration_scanner.models import PQ_FAMILIES, Confidence, Usage
from pq_migration_scanner.textutil import LineIndex, lex_c_like

Classified = tuple[str, Usage, Confidence, str] | None


@dataclass(frozen=True, slots=True)
class GoPkg:
    rule: str
    classify: Callable[[str], Classified]
    fallback: tuple[str, Usage, str] | None = None


def _table(entries: dict[str, tuple[str, Usage, str]], conf: Confidence = HIGH):
    def classify(ident: str) -> Classified:
        if ident in entries:
            family, usage, what = entries[ident]
            return family, usage, conf, what
        return None

    return classify


def _names(names: str, family: str, usage: Usage, what: str) -> dict[str, tuple[str, Usage, str]]:
    return {name: (family, usage, what) for name in names.split()}


_RSA = {
    **_names("GenerateKey GenerateMultiPrimeKey", "rsa", U, "RSA key generation"),
    **_names(
        "EncryptOAEP DecryptOAEP EncryptPKCS1v15 DecryptPKCS1v15 DecryptPKCS1v15SessionKey",
        "rsa",
        K,
        "RSA encryption",
    ),
    **_names("SignPKCS1v15 SignPSS VerifyPKCS1v15 VerifyPSS", "rsa", S, "RSA signature"),
    **_names("PSSOptions", "rsa", S, "RSA-PSS options"),
    **_names("OAEPOptions PKCS1v15DecryptOptions", "rsa", K, "RSA decryption options"),
}
_ECDSA = _names("GenerateKey Sign SignASN1 Verify VerifyASN1", "ecdsa", S, "ECDSA")
_ECDH = {
    **_names("P256 P384 P521", "ecdh", K, "ECDH curve"),
    **_names("X25519", "xdh", K, "X25519 key agreement"),
}
_ELLIPTIC = _names(
    "P224 P256 P384 P521 GenerateKey Marshal Unmarshal MarshalCompressed UnmarshalCompressed",
    "ec",
    U,
    "elliptic curve",
)
_ED25519 = _names(
    "GenerateKey Sign Verify VerifyWithOptions NewKeyFromSeed", "eddsa", S, "Ed25519 signature"
)
_DSA = _names("GenerateParameters GenerateKey Sign Verify", "dsa", S, "DSA")
_X509 = {
    **_names(
        "ParsePKCS1PrivateKey ParsePKCS1PublicKey MarshalPKCS1PrivateKey MarshalPKCS1PublicKey",
        "rsa",
        U,
        "PKCS#1 RSA key encoding",
    ),
    **_names("ParseECPrivateKey MarshalECPrivateKey", "ec", U, "SEC 1 EC key encoding"),
    **_names(
        "MD5WithRSA SHA1WithRSA SHA256WithRSA SHA384WithRSA SHA512WithRSA "
        "SHA256WithRSAPSS SHA384WithRSAPSS SHA512WithRSAPSS",
        "rsa",
        S,
        "X.509 RSA signature algorithm",
    ),
    **_names(
        "ECDSAWithSHA1 ECDSAWithSHA256 ECDSAWithSHA384 ECDSAWithSHA512",
        "ecdsa",
        S,
        "X.509 ECDSA signature algorithm",
    ),
    **_names("PureEd25519", "eddsa", S, "X.509 Ed25519 signature algorithm"),
    **_names("DSAWithSHA1 DSAWithSHA256", "dsa", S, "X.509 DSA signature algorithm"),
}
_X509_KEY_ALGS = {
    "RSA": ("rsa", U, "X.509 RSA public key algorithm"),
    "ECDSA": ("ecdsa", S, "X.509 ECDSA public key algorithm"),
    "Ed25519": ("eddsa", S, "X.509 Ed25519 public key algorithm"),
    "DSA": ("dsa", S, "X.509 DSA public key algorithm"),
}


def _x509(ident: str) -> Classified:
    if ident in _X509:
        family, usage, what = _X509[ident]
        return family, usage, HIGH, what
    if ident in _X509_KEY_ALGS:
        family, usage, what = _X509_KEY_ALGS[ident]
        return family, usage, MED, what
    return None


_TLS_HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}


def _tls(ident: str) -> Classified:
    if ident in _TLS_HYBRID:
        return "hybrid-kem", K, HIGH, "hybrid post-quantum TLS group"
    if ident in ("CurveP256", "CurveP384", "CurveP521"):
        return "ecdh", K, HIGH, "TLS ECDH group"
    if ident == "X25519":
        return "xdh", K, HIGH, "TLS X25519 group"
    if ident.startswith("TLS_ECDHE_"):
        return "ecdh", K, HIGH, "TLS cipher suite with ECDHE key exchange"
    if ident.startswith("TLS_RSA_"):
        return "rsa", K, HIGH, "TLS cipher suite with RSA key transport"
    if ident.startswith(("PKCS1WithSHA", "PSSWithSHA")):
        return "rsa", S, HIGH, "TLS RSA signature scheme"
    if ident.startswith("ECDSAWith"):
        return "ecdsa", S, HIGH, "TLS ECDSA signature scheme"
    if ident == "Ed25519":
        return "eddsa", S, HIGH, "TLS Ed25519 signature scheme"
    if ident in ("LoadX509KeyPair", "X509KeyPair"):
        return "unspecified", S, LOW, "TLS certificate key pair (key type decided by the file)"
    return None


_SSH_FUNCS = frozenset(
    {
        "ParsePrivateKey",
        "ParsePrivateKeyWithPassphrase",
        "ParseRawPrivateKey",
        "ParseRawPrivateKeyWithPassphrase",
        "NewSignerFromKey",
        "NewSignerFromSigner",
        "NewSignerWithAlgorithms",
        "ParseAuthorizedKey",
        "ParsePublicKey",
        "ParseKnownHosts",
        "NewPublicKey",
        "PublicKeys",
        "PublicKeysCallback",
        "FixedHostKey",
        "MarshalAuthorizedKey",
        "NewCertSigner",
    }
)


def _family_from_name(name: str) -> str | None:
    upper = name.upper()
    if "MLKEM" in upper:
        return "hybrid-kem"
    if "RSA" in upper:
        return "rsa"
    if "ECDSA" in upper:
        return "ecdsa"
    if "ED25519" in upper:
        return "eddsa"
    if "CURVE25519" in upper:
        return "xdh"
    if "ECDH" in upper:
        return "ecdh"
    if "DSA" in upper:
        return "dsa"
    if "DH" in upper:
        return "dh"
    return None


def _ssh(ident: str) -> Classified:
    if ident in _SSH_FUNCS:
        return "unspecified", S, MED, "SSH key handling"
    if ident.startswith(("KeyAlgo", "SigAlgo", "CertAlgo", "CertSigAlgo")):
        family = _family_from_name(ident)
        if family and family not in ("xdh", "ecdh", "dh", "hybrid-kem"):
            return family, S, HIGH, "SSH key algorithm"
        return None
    if "KeyExchange" in ident:
        family = _family_from_name(ident)
        if family in ("hybrid-kem", "xdh", "ecdh", "dh"):
            return family, K, HIGH, "SSH key exchange"
    return None


def _everything(family: str, usage: Usage, what: str) -> Callable[[str], Classified]:
    def classify(ident: str) -> Classified:
        return family, usage, HIGH, what

    return classify


GO_PACKAGES: dict[str, GoPkg] = {
    "crypto/rsa": GoPkg("go.stdlib", _table(_RSA), ("rsa", U, "crypto/rsa")),
    "crypto/ecdsa": GoPkg("go.stdlib", _table(_ECDSA), ("ecdsa", S, "crypto/ecdsa")),
    "crypto/ecdh": GoPkg("go.stdlib", _table(_ECDH), ("ecdh", K, "crypto/ecdh")),
    "crypto/elliptic": GoPkg("go.stdlib", _table(_ELLIPTIC), ("ec", U, "crypto/elliptic")),
    "crypto/ed25519": GoPkg("go.stdlib", _table(_ED25519), ("eddsa", S, "crypto/ed25519")),
    "golang.org/x/crypto/ed25519": GoPkg(
        "go.x-crypto", _table(_ED25519), ("eddsa", S, "x/crypto/ed25519")
    ),
    "crypto/dsa": GoPkg("go.stdlib", _table(_DSA), ("dsa", S, "crypto/dsa")),
    "crypto/x509": GoPkg("go.stdlib", _x509),
    "crypto/tls": GoPkg("go.tls", _tls),
    "crypto/mlkem": GoPkg("pq.in-use", _everything("ml-kem", K, "ML-KEM (crypto/mlkem)")),
    "filippo.io/mlkem768": GoPkg("pq.in-use", _everything("ml-kem", K, "ML-KEM-768")),
    "golang.org/x/crypto/curve25519": GoPkg(
        "go.x-crypto",
        _table(_names("X25519 ScalarMult ScalarBaseMult", "xdh", K, "X25519 key agreement")),
        ("xdh", K, "x/crypto/curve25519"),
    ),
    "golang.org/x/crypto/ssh": GoPkg(
        "go.x-crypto", _ssh, ("unspecified", U, "x/crypto/ssh (SSH key exchange and keys)")
    ),
    "golang.org/x/crypto/nacl/box": GoPkg(
        "go.x-crypto",
        _everything("xdh", K, "NaCl box (X25519)"),
        ("xdh", K, "x/crypto/nacl/box"),
    ),
    "golang.org/x/crypto/nacl/sign": GoPkg(
        "go.x-crypto",
        _everything("eddsa", S, "NaCl sign (Ed25519)"),
        ("eddsa", S, "x/crypto/nacl/sign"),
    ),
}

_IMPORT_SINGLE = re.compile(r"""^[ \t]*import[ \t]+(?:([\w.]+)[ \t]+)?"([^"]+)\"""", re.M)
_IMPORT_BLOCK = re.compile(r"^[ \t]*import[ \t]*\((.*?)\)", re.M | re.S)
_IMPORT_SPEC = re.compile(r"""(?:([\w.]+)[ \t]+)?"([^"]+)\"""")

# crypto/x509 style curve OIDs: asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
_OID_LITERAL = re.compile(r"\bObjectIdentifier\s*\{\s*(\d+(?:\s*,\s*\d+){2,})\s*,?\s*\}")

_JWT_IDENT = re.compile(
    r"\bSigningMethod(?:(RS|PS|ES)(256|384|512)|(Ed25519|EdDSA))\b"
    r"|\bjose\.((?:RS|PS|ES)(?:256|384|512)|EdDSA|RSA1_5|RSA_OAEP(?:_256)?"
    r"|ECDH_ES(?:_A(?:128|192|256)KW)?)\b"
)


def _imports(code: str) -> list[tuple[str, str, int]]:
    """(local name, import path, offset) for each import."""
    found: list[tuple[str, str, int]] = []
    for m in _IMPORT_SINGLE.finditer(code):
        found.append((m.group(1) or "", m.group(2), m.start(2)))
    for block in _IMPORT_BLOCK.finditer(code):
        for spec in _IMPORT_SPEC.finditer(block.group(1)):
            found.append((spec.group(1) or "", spec.group(2), block.start(1) + spec.start(2)))
    out = []
    for alias, path, offset in found:
        name = alias or _default_name(path)
        if name in ("_", "."):
            continue
        out.append((name, path, offset))
    return out


def _default_name(path: str) -> str:
    parts = path.split("/")
    last = parts[-1]
    if re.fullmatch(r"v\d+", last) and len(parts) > 1:
        last = parts[-2]
    return last.replace("-", "_").split(".")[0]


def _jose_name(ident: str) -> str:
    if ident.startswith("ECDH_ES_"):
        return "ECDH-ES+" + ident[len("ECDH_ES_") :]
    if ident == "RSA1_5":
        return ident
    return ident.replace("_", "-")


def detect(ctx: FileContext) -> None:
    lexed = lex_c_like(ctx.text, quotes="\"'`", multiline_quotes="`", raw_quotes="`")
    index = LineIndex(ctx.text)
    code = lexed.code_nostr
    for name, path, offset in _imports(lexed.code):
        pkg = GO_PACKAGES.get(path)
        if pkg is None:
            continue
        skip_spans = _curve_preferences(ctx, index, code, name) if path == "crypto/tls" else []
        classified = 0
        ref = re.compile(r"(?<![\w.])" + re.escape(name) + r"\.([A-Za-z_]\w*)")
        for m in ref.finditer(code):
            result = pkg.classify(m.group(1))
            if result is None:
                continue
            classified += 1
            if any(a <= m.start() < b for a, b in skip_spans):
                continue
            family, usage, conf, what = result
            rule = "pq.in-use" if family in PQ_FAMILIES else pkg.rule
            line, col = index.position(m.start())
            what = f"{what} ({name}.{m.group(1)})"
            ctx.add(rule, family, usage, conf, line, col, what, curve=curve_name(m.group(1)))
        if classified == 0 and pkg.fallback is not None:
            family, usage, what = pkg.fallback
            line, col = index.position(offset)
            ctx.add(
                "go.import",
                family,
                usage,
                MED,
                line,
                col,
                f"imports {what}; no recognised call in this file",
            )
    for m in _JWT_IDENT.finditer(code):
        if m.group(1):
            alg = m.group(1) + m.group(2)
        elif m.group(3):
            alg = "EdDSA"
        else:
            alg = _jose_name(m.group(4))
        if alg not in JOSE_ALGS:
            continue
        family, usage = JOSE_ALGS[alg]
        line, col = index.position(m.start())
        what = f"JOSE algorithm {alg} ({m.group()})"
        ctx.add("go.jwt", family, usage, HIGH, line, col, what, curve=JOSE_CURVES.get(alg, ""))
    for hit in member_curve_hits(code):
        ctx.add_hit(hit, *index.position(hit.start))
    for m in _OID_LITERAL.finditer(code):
        oid = ".".join(re.split(r"\s*,\s*", m.group(1)))
        hit = curve_hit(oid, m.start())
        if hit is not None:
            ctx.add_hit(hit, *index.position(m.start()))
    detect_jwks(ctx, lexed.code, index)
    for lit in lexed.strings:
        if not lit.value:
            continue
        context = literal_context(ctx.text, lit.start, lit.end)
        for hit in string_literal_hits(lit.value, context):
            hit_line, hit_col = index.position(lit.start + 1 + hit.start)
            ctx.add_hit(hit, hit_line, hit_col)
    for line_no, line in enumerate(ctx.lines, 1):
        if "tlsmlkem" in line or "tlskyber" in line:
            check_godebug(ctx, line, line_no)


_CURVE_PREFS = r"CurvePreferences\s*(?::|=)\s*\[\]{name}\.CurveID\s*\{{"


def _curve_preferences(
    ctx: FileContext, index: LineIndex, code: str, name: str
) -> list[tuple[int, int]]:
    """Summarise literal CurvePreferences lists; return their spans."""
    spans: list[tuple[int, int]] = []
    pattern = re.compile(_CURVE_PREFS.format(name=re.escape(name)))
    for m in pattern.finditer(code):
        close = code.find("}", m.end())
        if close == -1:
            continue
        body = code[m.end() : close]
        curves = re.findall(re.escape(name) + r"\.(\w+)", body)
        if not curves:
            continue
        spans.append((m.end(), close))
        line, col = index.position(m.start())
        listed = ", ".join(curves)
        hybrid = [c for c in curves if c in _TLS_HYBRID]
        if hybrid:
            ctx.add(
                "pq.in-use",
                "hybrid-kem",
                K,
                HIGH,
                line,
                col,
                f"CurvePreferences includes {hybrid[0]} ({listed})",
            )
        else:
            family = "xdh" if curves[0] == "X25519" else "ecdh"
            ctx.add(
                "go.tls-curve-preferences",
                family,
                K,
                HIGH,
                line,
                col,
                f"CurvePreferences without a hybrid post-quantum group ({listed})",
                curve=curve_name(curves[0]),  # like the family: the preferred group
            )
    return spans

# pqscan: ignore-file  -- API tables for the Java detector, not crypto use
"""Java / Kotlin detector (light): JCA getInstance strings, Bouncy Castle, JOSE constants."""

from __future__ import annotations

import re

from pq_migration_scanner.detectors.common import (
    HIGH,
    JOSE_ALGS,
    JOSE_CURVES,
    MED,
    FileContext,
    K,
    S,
    U,
    curve_name,
    detect_jwks,
    literal_context,
    member_curve_hits,
    string_literal_hits,
)
from pq_migration_scanner.models import PQ_FAMILIES, Confidence, Usage
from pq_migration_scanner.textutil import LineIndex, lex_c_like

Classified = tuple[str, Usage, Confidence, str] | None

_GET_INSTANCE = re.compile(
    r"""\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KEM)\s*\.\s*getInstance"""
    r"""\s*\(\s*"([^"]+)\""""
)
_PARAM_SPEC = re.compile(r"""\bnew\s+(ECGenParameterSpec|NamedParameterSpec)\s*\(\s*"([^"]+)\"""")
_RSA_SPEC = re.compile(r"\bnew\s+RSAKeyGenParameterSpec\s*\(")
_NAMED_SPEC_CONST = re.compile(r"\bNamedParameterSpec\.(X25519|X448|ED25519|ED448)\b")

_BOUNCY: dict[str, tuple[str, Usage]] = {
    "RSAKeyPairGenerator": ("rsa", U),
    "RSAEngine": ("rsa", U),
    "RSABlindedEngine": ("rsa", U),
    "RSADigestSigner": ("rsa", S),
    "PSSSigner": ("rsa", S),
    "OAEPEncoding": ("rsa", K),
    "PKCS1Encoding": ("rsa", K),
    "ECKeyPairGenerator": ("ec", U),
    "ECDSASigner": ("ecdsa", S),
    "ECDHBasicAgreement": ("ecdh", K),
    "ECDHCBasicAgreement": ("ecdh", K),
    "DSASigner": ("dsa", S),
    "DSAKeyPairGenerator": ("dsa", S),
    "DHBasicAgreement": ("dh", K),
    "DHAgreement": ("dh", K),
    "DHKeyPairGenerator": ("dh", K),
    "Ed25519Signer": ("eddsa", S),
    "Ed448Signer": ("eddsa", S),
    "Ed25519KeyPairGenerator": ("eddsa", S),
    "X25519Agreement": ("xdh", K),
    "X448Agreement": ("xdh", K),
    "X25519KeyPairGenerator": ("xdh", K),
}
_BOUNCY_RE = re.compile(r"\bnew\s+(?:[\w.]+\.)?(" + "|".join(_BOUNCY) + r")\s*\(")

_JOSE_IDENT = re.compile(
    r"\b(?:SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|SIG|KEY)\.("
    r"(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448|RSA1_5|RSA_OAEP(?:_256|_384|_512)?"
    r"|ECDH_ES(?:_A(?:128|192|256)KW)?)\b"
)
_JAVA_JWT = re.compile(r"\bAlgorithm\.(RSA|ECDSA)(256|384|512)(K?)\s*\(")


def _pq(alg: str) -> Classified:
    upper = alg.upper()
    if upper.startswith("ML-KEM"):
        return "ml-kem", K, HIGH, f"ML-KEM ({alg})"
    if upper.startswith("ML-DSA"):
        return "ml-dsa", S, HIGH, f"ML-DSA ({alg})"
    if upper.startswith("SLH-DSA"):
        return "slh-dsa", S, HIGH, f"SLH-DSA ({alg})"
    return None


def classify_jca(kind: str, alg: str) -> Classified:
    pq = _pq(alg)
    if pq:
        return pq
    upper = alg.upper()
    what = f'{kind}.getInstance("{alg}")'
    if kind in ("KeyPairGenerator", "KeyFactory"):
        table: dict[str, tuple[str, Usage]] = {
            "RSA": ("rsa", U),
            "RSASSA-PSS": ("rsa", S),
            "EC": ("ec", U),
            "DSA": ("dsa", S),
            "DH": ("dh", K),
            "DIFFIEHELLMAN": ("dh", K),
            "XDH": ("xdh", K),
            "X25519": ("xdh", K),
            "X448": ("xdh", K),
            "EDDSA": ("eddsa", S),
            "ED25519": ("eddsa", S),
            "ED448": ("eddsa", S),
        }
        if upper in table:
            family, usage = table[upper]
            return family, usage, HIGH, what
        return None
    if kind == "Signature":
        if "RSA" in upper:
            return "rsa", S, HIGH, what
        if "ECDSA" in upper:
            return "ecdsa", S, HIGH, what
        if upper in ("ED25519", "ED448", "EDDSA"):
            return "eddsa", S, HIGH, what
        if "DSA" in upper:
            return "dsa", S, HIGH, what
        return None
    if kind == "KeyAgreement":
        if upper.startswith("ECDH") or upper == "ECMQV":
            return "ecdh", K, HIGH, what
        if upper in ("DH", "DIFFIEHELLMAN"):
            return "dh", K, HIGH, what
        if upper in ("XDH", "X25519", "X448"):
            return "xdh", K, HIGH, what
        return None
    if kind == "Cipher":
        if upper.startswith("RSA"):
            return "rsa", K, HIGH, what
        if upper.startswith("ECIES"):
            return "ecdh", K, HIGH, what
        return None
    if kind == "KEM" and upper.startswith("DHKEM"):
        return "ecdh", K, HIGH, f"{what} (DHKEM over ECDH/X25519)"
    return None


# Standard JCA names that, as a bare string literal, almost always name the
# algorithm even when it reaches getInstance through a variable or a registry.
_JCA_NAMES: dict[str, tuple[str, Usage]] = {
    "RSA": ("rsa", U),
    "RSASSA-PSS": ("rsa", S),
    "EC": ("ec", U),
    "ECDSA": ("ecdsa", S),
    "ECDH": ("ecdh", K),
    "DSA": ("dsa", S),
    "DH": ("dh", K),
    "DiffieHellman": ("dh", K),
    "XDH": ("xdh", K),
    "X25519": ("xdh", K),
    "X448": ("xdh", K),
    "EdDSA": ("eddsa", S),
    "Ed25519": ("eddsa", S),
    "Ed448": ("eddsa", S),
}
_JCA_SIGNATURE = re.compile(r"SHA(?:1|224|256|384|512|3-256|3-384|3-512)with(RSA|ECDSA|DSA)\S*")
_JCA_RSA_CIPHER = re.compile(r"RSA/(?:ECB|NONE)/\w+")


def _jca_name(value: str) -> Classified:
    if value in _JCA_NAMES:
        family, usage = _JCA_NAMES[value]
        return family, usage, MED, f'JCA algorithm name "{value}"'
    m = _JCA_SIGNATURE.fullmatch(value)
    if m:
        family = {"RSA": "rsa", "ECDSA": "ecdsa", "DSA": "dsa"}[m.group(1)]
        return family, S, MED, f'JCA signature algorithm "{value}"'
    if _JCA_RSA_CIPHER.fullmatch(value):
        return "rsa", K, MED, f'JCA RSA cipher transformation "{value}"'
    return None


def _curve(name: str) -> Classified:
    upper = name.upper()
    if upper in ("X25519", "X448"):
        return "xdh", K, HIGH, f"{name} parameter spec"
    if upper in ("ED25519", "ED448"):
        return "eddsa", S, HIGH, f"{name} parameter spec"
    return "ec", U, HIGH, f"EC curve {name}"


def detect(ctx: FileContext) -> None:
    lexed = lex_c_like(ctx.text, quotes="\"'", multiline_quotes="")
    index = LineIndex(ctx.text)
    code = lexed.code

    def add(rule: str, result: Classified, offset: int, curve: str = "") -> None:
        if result is None:
            return
        family, usage, conf, what = result
        line, col = index.position(offset)
        rule = "pq.in-use" if family in PQ_FAMILIES else rule
        ctx.add(rule, family, usage, conf, line, col, what, curve=curve)

    consumed: set[int] = set()
    for m in _GET_INSTANCE.finditer(code):
        add("java.jca", classify_jca(m.group(1), m.group(2)), m.start())
        consumed.add(m.start(2) - 1)
    for m in _PARAM_SPEC.finditer(code):
        add("java.jca", _curve(m.group(2)), m.start(), curve_name(m.group(2)))
        consumed.add(m.start(2) - 1)
    for m in _RSA_SPEC.finditer(code):
        add("java.jca", ("rsa", U, HIGH, "RSAKeyGenParameterSpec"), m.start())
    for m in _NAMED_SPEC_CONST.finditer(code):
        add("java.jca", _curve(m.group(1)), m.start())
    for m in _BOUNCY_RE.finditer(code):
        family, usage = _BOUNCY[m.group(1)]
        add("java.bouncycastle", (family, usage, HIGH, f"Bouncy Castle {m.group(1)}"), m.start())
    for m in _JOSE_IDENT.finditer(lexed.code_nostr):
        ident = m.group(1)
        if ident.startswith("ECDH_ES_"):
            alg = "ECDH-ES+" + ident[len("ECDH_ES_") :]
        elif ident == "RSA1_5":
            alg = ident
        else:
            alg = ident.replace("_", "-")
        if alg in JOSE_ALGS:
            family, usage = JOSE_ALGS[alg]
            what = f"JOSE algorithm {alg} ({m.group()})"
            add("java.jose", (family, usage, HIGH, what), m.start(), JOSE_CURVES.get(alg, ""))
    for m in _JAVA_JWT.finditer(lexed.code_nostr):
        kind, bits, koblitz = m.groups()
        family = "rsa" if kind == "RSA" else "ecdsa"
        curve = JOSE_CURVES.get(f"ES{bits}{koblitz}", "") if family == "ecdsa" else ""
        what = f"java-jwt Algorithm.{kind}{bits}{koblitz}"  # ECDSA256K is secp256k1, not P-256
        add("java.jose", (family, S, HIGH, what), m.start(), curve)
    for hit in member_curve_hits(lexed.code_nostr):
        ctx.add_hit(hit, *index.position(hit.start))
    detect_jwks(ctx, code, index)
    for lit in lexed.strings:
        if not lit.value or lit.start in consumed:
            continue
        context = literal_context(ctx.text, lit.start, lit.end)
        hits = string_literal_hits(lit.value, context)
        for hit in hits:
            hit_line, hit_col = index.position(lit.start + 1 + hit.start)
            ctx.add_hit(hit, hit_line, hit_col)
        if not hits:
            add("java.jca", _jca_name(lit.value), lit.start)

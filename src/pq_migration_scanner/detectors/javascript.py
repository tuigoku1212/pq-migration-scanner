# pqscan: ignore-file  -- API patterns for the JavaScript detector, not crypto use
"""JavaScript / TypeScript detector (token level, after stripping comments).

Covers node:crypto, WebCrypto algorithm names, JOSE ``alg`` strings
(jsonwebtoken, jose), JWK objects, and a few popular libraries (node-forge,
node-rsa, elliptic, tweetnacl, @noble/curves).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from pq_migration_scanner.detectors.common import (
    HIGH,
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
from pq_migration_scanner.models import Confidence, Usage
from pq_migration_scanner.textutil import LineIndex, lex_c_like

Result = tuple[str, Usage, Confidence, str] | None

_NODE_KEY_TYPES: dict[str, tuple[str, Usage]] = {
    "rsa": ("rsa", U),
    "rsa-pss": ("rsa", S),
    "dsa": ("dsa", S),
    "ec": ("ec", U),
    "ed25519": ("eddsa", S),
    "ed448": ("eddsa", S),
    "x25519": ("xdh", K),
    "x448": ("xdh", K),
    "dh": ("dh", K),
    "ml-kem-512": ("ml-kem", K),
    "ml-kem-768": ("ml-kem", K),
    "ml-kem-1024": ("ml-kem", K),
    "ml-dsa-44": ("ml-dsa", S),
    "ml-dsa-65": ("ml-dsa", S),
    "ml-dsa-87": ("ml-dsa", S),
}


def _keypair(m: re.Match[str]) -> Result:
    key_type = m.group(2)
    if key_type in _NODE_KEY_TYPES:
        family, usage = _NODE_KEY_TYPES[key_type]
        return family, usage, HIGH, f"{m.group(1)}('{key_type}')"
    if key_type.startswith("slh-dsa"):
        return "slh-dsa", S, HIGH, f"{m.group(1)}('{key_type}')"
    return None


def _sign_alg(m: re.Match[str]) -> Result:
    alg = m.group(3).lower()
    what = f"{m.group(1)}('{m.group(3)}')"
    if "rsa" in alg:
        return "rsa", S, HIGH, what
    if "ecdsa" in alg:
        return "ecdsa", S, HIGH, what
    if "dsa" in alg:
        return "dsa", S, HIGH, what
    # A bare digest name: the key decides the algorithm (RSA, ECDSA or DSA).
    return "unspecified", S, MED, f"{what}: signature, key type decides the algorithm"


def _fixed(family: str, usage: Usage, conf: Confidence, what: str) -> Callable[..., Result]:
    def classify(m: re.Match[str]) -> Result:
        return family, usage, conf, what.format(*m.groups())

    return classify


def _elliptic(m: re.Match[str]) -> Result:
    curve = m.group(2).lower()
    if curve == "ed25519":
        return "eddsa", S, HIGH, f"elliptic EdDSA('{curve}')"
    if curve == "curve25519":
        return "xdh", K, HIGH, f"elliptic EC('{curve}')"
    return "ec", U, HIGH, f"elliptic EC('{curve}')"


@dataclass(frozen=True, slots=True)
class Pattern:
    regex: re.Pattern[str]
    rule: str
    classify: Callable[[re.Match[str]], Result]


PATTERNS: list[Pattern] = [
    Pattern(
        re.compile(r"""\b(generateKeyPair(?:Sync)?)\s*\(\s*['"`]([\w-]+)['"`]"""),
        "js.node-crypto",
        _keypair,
    ),
    Pattern(
        re.compile(r"""\b(createSign|createVerify)\s*\(\s*(['"`])([^'"`]+)\2"""),
        "js.node-crypto",
        _sign_alg,
    ),
    Pattern(
        re.compile(r"\bcreateECDH\s*\("),
        "js.node-crypto",
        _fixed("ecdh", K, HIGH, "createECDH() key agreement"),
    ),
    Pattern(
        re.compile(r"\b(createDiffieHellman(?:Group)?|getDiffieHellman)\s*\("),
        "js.node-crypto",
        _fixed("dh", K, HIGH, "{0}() Diffie-Hellman key agreement"),
    ),
    Pattern(
        re.compile(r"\b(publicEncrypt|privateDecrypt)\s*\("),
        "js.node-crypto",
        _fixed("rsa", K, HIGH, "{0}() RSA encryption"),
    ),
    Pattern(
        re.compile(r"\b(privateEncrypt|publicDecrypt)\s*\("),
        "js.node-crypto",
        _fixed("rsa", S, MED, "{0}() raw RSA private-key operation"),
    ),
    Pattern(
        re.compile(r"\bcrypto\.diffieHellman\s*\("),
        "js.node-crypto",
        _fixed("unspecified", K, MED, "crypto.diffieHellman() (DH, ECDH or X25519 keys)"),
    ),
    Pattern(
        re.compile(r"\bcrypto\.(sign|verify)\s*\("),
        "js.node-crypto",
        _fixed("unspecified", S, MED, "crypto.{0}() one-shot signature"),
    ),
    Pattern(
        re.compile(r"\bnew\s+NodeRSA\s*\("),
        "js.libs",
        _fixed("rsa", U, HIGH, "node-rsa key"),
    ),
    Pattern(
        re.compile(r"\bpki\.rsa\.(generateKeyPair|setPublicKey|setPrivateKey|encrypt)\b"),
        "js.libs",
        _fixed("rsa", U, HIGH, "node-forge pki.rsa.{0}"),
    ),
    Pattern(
        re.compile(r"\bpki\.(privateKeyFromPem|publicKeyFromPem|privateKeyToPem|publicKeyToPem)\b"),
        "js.libs",
        _fixed("rsa", U, MED, "node-forge pki.{0} (RSA keys)"),
    ),
    Pattern(
        re.compile(r"\bpki\.ed25519\.(\w+)"),
        "js.libs",
        _fixed("eddsa", S, HIGH, "node-forge pki.ed25519.{0}"),
    ),
    Pattern(
        re.compile(r"""\bnew\s+(?:\w+\.)?(ec|EC|eddsa|EdDSA)\s*\(\s*['"](\w+)['"]"""),
        "js.libs",
        _elliptic,
    ),
    Pattern(
        re.compile(r"\bnacl\.(box|scalarMult)\b"),
        "js.libs",
        _fixed("xdh", K, HIGH, "tweetnacl nacl.{0} (X25519)"),
    ),
    Pattern(
        re.compile(r"\bnacl\.sign\b"),
        "js.libs",
        _fixed("eddsa", S, HIGH, "tweetnacl nacl.sign (Ed25519)"),
    ),
    Pattern(
        re.compile(r"\b(secp256k1|p256|p384|p521)\.(sign|verify)\s*\("),
        "js.libs",
        _fixed("ecdsa", S, MED, "{0}.{1}() ECDSA"),
    ),
    Pattern(
        re.compile(r"\b(secp256k1|p256|p384|p521)\.getSharedSecret\s*\("),
        "js.libs",
        _fixed("ecdh", K, MED, "{0}.getSharedSecret() ECDH"),
    ),
    Pattern(
        re.compile(r"\b(ed25519|ed448)\.(sign|verify)\s*\("),
        "js.libs",
        _fixed("eddsa", S, MED, "{0}.{1}() EdDSA"),
    ),
    Pattern(
        re.compile(r"\b(x25519|x448)\.(getSharedSecret|scalarMult)\s*\("),
        "js.libs",
        _fixed("xdh", K, MED, "{0}.{1}() key agreement"),
    ),
]


def detect(ctx: FileContext) -> None:
    lexed = lex_c_like(ctx.text, quotes="\"'`", multiline_quotes="`")
    index = LineIndex(ctx.text)
    for pattern in PATTERNS:
        for m in pattern.regex.finditer(lexed.code):
            if lexed.in_string(m.start()):
                continue  # e.g. an error message that names the API
            result = pattern.classify(m)
            if result is None:
                continue
            family, usage, conf, what = result
            rule = "pq.in-use" if family in ("ml-kem", "ml-dsa", "slh-dsa") else pattern.rule
            line, col = index.position(m.start())
            # new EC('p256'), secp256k1.sign(): the match names the curve
            ctx.add(rule, family, usage, conf, line, col, what, curve=curve_name(m.group()))
    for hit in member_curve_hits(lexed.code_nostr):
        ctx.add_hit(hit, *index.position(hit.start))
    detect_jwks(ctx, lexed.code, index)
    for lit in lexed.strings:
        if not lit.value:
            continue
        context = literal_context(ctx.text, lit.start, lit.end)
        for hit in string_literal_hits(lit.value, context, webcrypto=True):
            hit_line, hit_col = index.position(lit.start + 1 + hit.start)
            ctx.add_hit(hit, hit_line, hit_col)

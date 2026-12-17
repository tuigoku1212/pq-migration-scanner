# pqscan: ignore-file  -- identifier tables: algorithm names here are data, not crypto use
"""Shared detector plumbing and identifier tables.

Several languages and file formats spell algorithms the same way: a JOSE
``alg`` value, an SSH algorithm name or an OpenSSL cipher suite looks the same
in a YAML file, a Go string and a Python constant. Those tables and the token
scanner that applies them live here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from pq_migration_scanner.der import CURVE_OIDS
from pq_migration_scanner.models import PQ_FAMILIES as PQ_FAMILY_NAMES
from pq_migration_scanner.models import Confidence, Finding, Usage
from pq_migration_scanner.textutil import LineIndex, make_snippet

K = Usage.KEY_EXCHANGE
S = Usage.SIGNATURE
U = Usage.UNKNOWN
HIGH = Confidence.HIGH
MED = Confidence.MEDIUM
LOW = Confidence.LOW


@dataclass(slots=True)
class FileContext:
    """One file being scanned, plus the findings collected for it."""

    path: str
    text: str
    language: str
    in_tests: bool = False
    lines: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    parse_error: str | None = None

    def __post_init__(self) -> None:
        if not self.lines:
            self.lines = self.text.splitlines()

    def line_text(self, line: int) -> str:
        return self.lines[line - 1] if 1 <= line <= len(self.lines) else ""

    def add(
        self,
        rule_id: str,
        family: str,
        usage: Usage,
        confidence: Confidence,
        line: int,
        column: int | None,
        message: str,
        *,
        snippet: str | None = None,
        **extra: str,
    ) -> None:
        if family in PQ_FAMILY_NAMES:
            # SecP256r1MLKEM768 is hybrid, not P-256 exposure: only classical findings get a curve.
            extra.pop("curve", None)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                family=family,
                usage=usage,
                confidence=confidence,
                path=self.path,
                line=line,
                column=column,
                snippet=snippet if snippet is not None else make_snippet(self.line_text(line)),
                message=message,
                language=self.language,
                in_tests=self.in_tests,
                extra={key: value for key, value in extra.items() if value},
            )
        )

    def add_hit(self, hit: Hit, line: int, column: int | None) -> None:
        self.add(
            hit.rule_id,
            hit.family,
            hit.usage,
            hit.confidence,
            line,
            column,
            hit.what,
            protocol=hit.protocol,
            curve=hit.curve,
        )


# ---------------------------------------------------------------------------
# Identifier tables
# ---------------------------------------------------------------------------

# JOSE "alg" values (RFC 7518, RFC 8037, RFC 8812, RFC 9864).
JOSE_ALGS: dict[str, tuple[str, Usage]] = {
    **{f"RS{n}": ("rsa", S) for n in (256, 384, 512)},
    **{f"PS{n}": ("rsa", S) for n in (256, 384, 512)},
    **{f"ES{n}": ("ecdsa", S) for n in (256, 384, 512)},
    "ES256K": ("ecdsa", S),
    "EdDSA": ("eddsa", S),
    "Ed25519": ("eddsa", S),
    "Ed448": ("eddsa", S),
    "RSA1_5": ("rsa", K),
    "RSA-OAEP": ("rsa", K),
    "RSA-OAEP-256": ("rsa", K),
    "RSA-OAEP-384": ("rsa", K),
    "RSA-OAEP-512": ("rsa", K),
    "ECDH-ES": ("ecdh", K),
    "ECDH-ES+A128KW": ("ecdh", K),
    "ECDH-ES+A192KW": ("ecdh", K),
    "ECDH-ES+A256KW": ("ecdh", K),
}
# Values that are also ordinary words for curves or key types: only reported
# when the surrounding line talks about an algorithm.
JOSE_AMBIGUOUS = frozenset({"Ed25519", "Ed448"})

WEBCRYPTO_ALGS: dict[str, tuple[str, Usage]] = {
    "RSA-OAEP": ("rsa", K),
    "RSA-PSS": ("rsa", S),
    "RSASSA-PKCS1-v1_5": ("rsa", S),
    "ECDSA": ("ecdsa", S),
    "ECDH": ("ecdh", K),
    "Ed25519": ("eddsa", S),
    "Ed448": ("eddsa", S),
    "X25519": ("xdh", K),
    "X448": ("xdh", K),
}

_SSH_KEX = {
    "diffie-hellman-group1-sha1": "dh",
    "diffie-hellman-group14-sha1": "dh",
    "diffie-hellman-group14-sha256": "dh",
    "diffie-hellman-group15-sha512": "dh",
    "diffie-hellman-group16-sha512": "dh",
    "diffie-hellman-group17-sha512": "dh",
    "diffie-hellman-group18-sha512": "dh",
    "diffie-hellman-group-exchange-sha1": "dh",
    "diffie-hellman-group-exchange-sha256": "dh",
    "ecdh-sha2-nistp256": "ecdh",
    "ecdh-sha2-nistp384": "ecdh",
    "ecdh-sha2-nistp521": "ecdh",
    "curve25519-sha256": "xdh",
    "curve25519-sha256@libssh.org": "xdh",
    "curve448-sha512": "xdh",
}
_SSH_SIG = {
    "ssh-rsa": "rsa",
    "rsa-sha2-256": "rsa",
    "rsa-sha2-512": "rsa",
    "ssh-rsa-cert-v01@openssh.com": "rsa",
    "rsa-sha2-256-cert-v01@openssh.com": "rsa",
    "rsa-sha2-512-cert-v01@openssh.com": "rsa",
    "ssh-dss": "dsa",
    "ssh-dss-cert-v01@openssh.com": "dsa",
    "ecdsa-sha2-nistp256": "ecdsa",
    "ecdsa-sha2-nistp384": "ecdsa",
    "ecdsa-sha2-nistp521": "ecdsa",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ecdsa",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ecdsa",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa",
    "ssh-ed25519": "eddsa",
    "ssh-ed25519-cert-v01@openssh.com": "eddsa",
    "sk-ssh-ed25519@openssh.com": "eddsa",
    "ssh-ed448": "eddsa",
}
SSH_ALGS: dict[str, tuple[str, Usage]] = {
    **{name: (fam, K) for name, fam in _SSH_KEX.items()},
    **{name: (fam, S) for name, fam in _SSH_SIG.items()},
}

# Post-quantum and hybrid names (matched case-insensitively).
PQ_TOKENS: dict[str, tuple[str, Usage, str]] = {}
for _name in (
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519_mlkem768",
    "p256_mlkem768",
    "p384_mlkem1024",
):
    PQ_TOKENS[_name] = ("hybrid-kem", K, "tls")
for _name in ("x25519kyber768draft00", "x25519kyber768", "x25519_kyber768", "p256_kyber768"):
    PQ_TOKENS[_name] = ("hybrid-kem", K, "tls")  # pre-standard Kyber drafts, still hybrid PQ
for _name in (
    "sntrup761x25519-sha512@openssh.com",
    "sntrup761x25519-sha512",
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
):
    PQ_TOKENS[_name] = ("hybrid-kem", K, "ssh")
for _name in (
    "ml-kem",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "mlkem512",
    "mlkem768",
    "mlkem1024",
):
    PQ_TOKENS[_name] = ("ml-kem", K, "")
for _name in ("ml-dsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "mldsa44", "mldsa65", "mldsa87"):
    PQ_TOKENS[_name] = ("ml-dsa", S, "")
PQ_TOKENS["slh-dsa"] = ("slh-dsa", S, "")
_SLH_DSA = re.compile(r"^slh-dsa-(?:sha2|shake)-(?:128|192|256)[sf]$")

TLS_GROUPS: dict[str, str] = {
    "x25519": "xdh",
    "x448": "xdh",
    **{
        name: "ecdh"
        for name in (
            "prime256v1",
            "secp256r1",
            "p-256",
            "p256",
            "curvep256",
            "secp384r1",
            "p-384",
            "p384",
            "curvep384",
            "secp521r1",
            "p-521",
            "p521",
            "curvep521",
            "secp256k1",
            "secp224r1",
            "prime192v1",
            "brainpoolp256r1",
            "brainpoolp384r1",
            "brainpoolp512r1",
            "brainpoolp256r1tls13",
            "brainpoolp384r1tls13",
            "brainpoolp512r1tls13",
        )
    },
    **{f"ffdhe{n}": "dh" for n in (2048, 3072, 4096, 6144, 8192)},
}


# ---------------------------------------------------------------------------
# Named curves
# ---------------------------------------------------------------------------


def _nist(bits: int, *more: str) -> dict[str, str]:
    names = (f"p-{bits}", f"p{bits}", f"secp{bits}r1", f"nistp{bits}", f"nist{bits}p", *more)
    return dict.fromkeys(names, f"P-{bits}")


# Every spelling of a curve (lower case) -> the name the key parser reports for
# it (der.CURVE_OIDS), so P-256, secp256r1, prime256v1 and nistp256 count as one
# curve. secp256k1 and the brainpool curves are different curves, not aliases.
CURVE_NAMES: dict[str, str] = {
    **_nist(256, "prime256v1"),
    **_nist(384),
    **_nist(521),
    **_nist(224),
    **_nist(192, "prime192v1"),
    "secp256k1": "secp256k1",
    **{n.lower(): n for n in ("brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1")},
    **{f"{n.lower()}tls13": n for n in ("brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1")},
    **CURVE_OIDS,  # "1.2.840.10045.3.1.7": "P-256", ...
}
# Short names that also occur as part numbers or sizes: only a curve when the
# line says so (curve, key type) or "NIST" comes first ("NIST P-256").
AMBIGUOUS_CURVES = frozenset(name for name in CURVE_NAMES if re.fullmatch(r"p-?\d+", name))
CURVE_CONTEXT = re.compile(r"(?i)curve|key.?type")
JWK_CRV_CONTEXT = re.compile(r"\bcrv\b")  # a JWK member: the JWK finding carries the curve
# JOSE ECDSA algorithms fix the curve (RFC 7518, RFC 8812).
JOSE_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}

# A curve inside a longer name: ecdsa-sha2-nistp256, tls.CurveP256,
# ECDSAWithP256AndSHA256, KeyAlgoECDSA256, ECDSA_P256_SHA256, ECC_SECG_P256K1.
# A bare "p" must not follow a letter or digit, so brainpoolP256r1, FRP256v1
# and sm2p256v1 (other curves) are not read as P-256.
_CURVE_IN_NAME = re.compile(
    r"(?i)(?:(?:nist|secp|prime|curve|with|ecdsa|ecdh)[-_]?p?|(?<![a-z0-9])p)[-_]?"
    r"(192|224|256|384|521)(?![0-9])(k)?"
)
# Constants that name an algorithm together with its curve: ECDSA_P256 and
# ECDH_P256 (Windows CNG), ECDSA_P256_SHA256 (ring, Tink), ECC_NIST_P256 (AWS
# KMS), EC_SIGN_P256_SHA256 (Cloud KMS), NIST_P256 (Tink), ecdsa-p256 (Vault).
CURVE_CONSTANT = re.compile(
    r"(?i)(?<![a-z0-9])(ECDSA|ECDH|ECC|EC|NIST)[-_](?:(NIST|SIGN|SECG)[-_])?(?:P[-_]?|SECP)"
    r"(?:192|224|256|384|521)(?:[KR]1)?(?:[-_][a-z0-9]+)*(?![a-z0-9])"
)


def curve_name(name: str) -> str:
    """Canonical name (P-256, secp256k1, ...) of the curve an identifier names, or ""."""
    low = name.lower()
    if low in CURVE_NAMES:
        return CURVE_NAMES[low]
    if name in JOSE_CURVES:
        return JOSE_CURVES[name]
    m = _CURVE_IN_NAME.search(name)
    if m is None:
        return ""
    bits, koblitz = m.groups()
    if koblitz:
        return "secp256k1" if bits == "256" else ""
    return f"P-{bits}"


def curve_hit(token: str, start: int, before: str = "", *, curve_ctx: bool = False) -> Hit | None:
    """A curve named on its own: prime256v1, 1.2.840.10045.3.1.7, ECDSA_P256, ...

    ``before`` is the text in front of the token ("NIST " makes P-256 certain).
    """
    low = token.lower()
    if low in CURVE_NAMES:
        if low in AMBIGUOUS_CURVES and not (curve_ctx or before.rstrip().lower().endswith("nist")):
            return None
        what = f"named curve OID {token}" if token[0].isdigit() else f"named curve {token}"
        return Hit("ec.curve", "ec", U, MED, what, start, token, curve=CURVE_NAMES[low])
    m = CURVE_CONSTANT.fullmatch(token)
    if m is None:
        return None
    prefix, kind = m.group(1).lower(), (m.group(2) or "").lower()
    if prefix == "ecdsa" or kind == "sign":
        family, usage = "ecdsa", S
    elif prefix == "ecdh":
        family, usage = "ecdh", K
    else:
        family, usage = "ec", U
    what = f"curve constant {token}"
    return Hit("ec.curve", family, usage, MED, what, start, token, curve=curve_name(token))


_BITS = re.compile(r"192|224|256|384|512|521")
_MEMBER = re.compile(r"(\w+)\s*\.\s*([A-Za-z_]\w*?(?:192|224|256|384|512|521)\w*)")


def member_curve_hit(member: str, owner: str, start: int = 0) -> Hit | None:
    """A library member that names a curve.

    SECObjectIdentifiers.secp256r1, ecdsa.NIST256p, KeySpec.ECC_NIST_P256,
    kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256 and Curve.P_256 (Nimbus JOSE+JWT).
    """
    if not _BITS.search(member):
        return None
    if owner.endswith(("Curve", "CurveName")):
        hit = curve_hit(member.replace("_", "-"), start, curve_ctx=True)
        return replace(hit, what=f"named curve {owner}.{member}") if hit else None
    hit = curve_hit(member, start)
    if hit is None and (m := CURVE_CONSTANT.search(member)):
        hit = curve_hit(m.group(), start)  # an enum value with a type prefix
    return hit


def member_curve_hits(code: str) -> list[Hit]:
    """Curve names and constants used as ``Owner.member`` in C-like code (strings blanked)."""
    hits = []
    for m in _MEMBER.finditer(code):
        hit = member_curve_hit(m.group(2), m.group(1), m.start(2))
        if hit is not None:
            hits.append(hit)
    return hits


ALG_CONTEXT = re.compile(r"(?i)alg")
CIPHER_CONTEXT = re.compile(r"(?i)cipher")
# Keywords that make a bare curve name (P-256, x25519) a TLS group setting. A
# singular "curve" is not enough: it usually names the curve of a signing key.
GROUP_CONTEXT = re.compile(
    r"(?i)(?:ecdh.?curves?|curves?.?pref|(?<![a-z])curves\b|(?<![a-z])groups?\b"
    r"|ecdhparameters|key.?shares?\b)"
)

TOKEN_RE = re.compile(r"[A-Za-z0-9@._+\-]+")

_IANA_SUITE = re.compile(r"^TLS_(ECDHE|ECDH|DHE|DH|RSA)_[A-Z0-9_]*?WITH_[A-Z0-9_]+$")
_OPENSSL_ECDH = re.compile(r"^(?:ECDHE|EECDH|AECDH|ECDH|kECDHE|kEECDH)[-+][A-Za-z0-9]")
_OPENSSL_DH = re.compile(r"^(?:DHE|EDH|ADH|kDHE|kEDH)[-+][A-Za-z0-9]")
_OPENSSL_RSA_KX = re.compile(
    r"^(?:AES|CAMELLIA|DES|RC4|SEED|IDEA|ARIA)\d*(?:-[A-Z0-9]+)*-(?:SHA\d*|MD5)$"
)
_KX_KEYWORDS = {
    "kEECDH": "ecdh",
    "kECDHE": "ecdh",
    "EECDH": "ecdh",
    "ECDHE": "ecdh",
    "kEDH": "dh",
    "kDHE": "dh",
    "EDH": "dh",
    "DHE": "dh",
    "kRSA": "rsa",
}


def classify_cipher_token(token: str, cipher_context: bool) -> str | None:
    """Key-exchange family of a TLS cipher suite token, if it has a classical one."""
    m = _IANA_SUITE.match(token)
    if m:
        return {"ECDHE": "ecdh", "ECDH": "ecdh", "DHE": "dh", "DH": "dh", "RSA": "rsa"}[m.group(1)]
    if _OPENSSL_ECDH.match(token):
        return "ecdh"
    if _OPENSSL_DH.match(token):
        return "dh"
    if cipher_context:
        if token in _KX_KEYWORDS:
            return _KX_KEYWORDS[token]
        if _OPENSSL_RSA_KX.match(token):
            return "rsa"
    return None


@dataclass(frozen=True, slots=True)
class Hit:
    rule_id: str
    family: str
    usage: Usage
    confidence: Confidence
    what: str
    start: int  # offset of the token inside the scanned text
    token: str
    protocol: str = ""
    curve: str = ""  # canonical curve name, see curve_name()


def pq_token(token: str) -> tuple[str, Usage, str] | None:
    low = token.lower()
    if low in PQ_TOKENS:
        return PQ_TOKENS[low]
    if _SLH_DSA.match(low):
        return ("slh-dsa", S, "")
    return None


def scan_tokens(text: str, context: str, *, jose: bool) -> list[Hit]:
    """Find algorithm identifiers among the tokens of ``text``.

    ``context`` is the surrounding source line; keywords in it (alg, cipher,
    curves/groups, curve) decide whether ambiguous tokens count.
    """
    alg_ctx = bool(ALG_CONTEXT.search(context))
    cipher_ctx = bool(CIPHER_CONTEXT.search(context))
    group_ctx = bool(GROUP_CONTEXT.search(context))
    curve_ctx = bool(CURVE_CONTEXT.search(context))
    jwk_crv = bool(JWK_CRV_CONTEXT.search(context))
    hits: list[Hit] = []
    for m in TOKEN_RE.finditer(text):
        token = m.group().rstrip(".")
        start = m.start()
        if not token or token[0] in "-+" or (start > 0 and text[start - 1] == "!"):
            continue
        pq = pq_token(token)
        if pq:
            family, usage, protocol = pq
            hits.append(
                Hit(
                    "pq.in-use",
                    family,
                    usage,
                    HIGH,
                    f"post-quantum algorithm {token}",
                    start,
                    token,
                    protocol,
                )
            )
            continue
        if token in SSH_ALGS:
            family, usage = SSH_ALGS[token]
            kind = "key exchange" if usage == K else "key algorithm"
            what = f"SSH {kind} {token}"
            curve = curve_name(token)
            hits.append(Hit("ssh.algorithm", family, usage, HIGH, what, start, token, "ssh", curve))
            continue
        if jose and token in JOSE_ALGS:
            if token in JOSE_AMBIGUOUS and not alg_ctx:
                continue
            family, usage = JOSE_ALGS[token]
            conf = HIGH if alg_ctx else MED
            what = f"JOSE alg {token}"
            curve = JOSE_CURVES.get(token, "")
            hits.append(Hit("jose.alg", family, usage, conf, what, start, token, curve=curve))
            continue
        cipher_family = classify_cipher_token(token, cipher_ctx)
        if cipher_family:
            kx = {
                "ecdh": "ECDHE key exchange",
                "dh": "DHE key exchange",
                "rsa": "RSA key transport",
            }[cipher_family]
            hits.append(
                Hit(
                    "tls.cipher-suite",
                    cipher_family,
                    K,
                    HIGH,
                    f"TLS cipher suite {token} ({kx})",
                    start,
                    token,
                    "tls",
                )
            )
            continue
        if group_ctx and token.lower() in TLS_GROUPS:
            hits.append(
                Hit(
                    "tls.groups",
                    TLS_GROUPS[token.lower()],
                    K,
                    HIGH,
                    f"TLS key-exchange group {token}",
                    start,
                    token,
                    "tls",
                    curve_name(token),
                )
            )
            continue
        if not jwk_crv:
            hit = curve_hit(token, start, text[:start], curve_ctx=curve_ctx)
            if hit is not None:
                hits.append(hit)
    return _prefer_hybrid(hits)


def _prefer_hybrid(hits: list[Hit]) -> list[Hit]:
    """A list that offers a hybrid PQ group first is already migrated.

    The classical groups next to it are fallbacks; they are folded into the
    positive finding instead of being reported as separate key exchanges.
    """
    hybrid = [h for h in hits if h.family == "hybrid-kem"]
    if not hybrid:
        return hits
    fallback_rules = {"tls.groups", "ssh.algorithm"}
    fallbacks = [
        h for h in hits if h.rule_id in fallback_rules and h.usage == K and h.family != "hybrid-kem"
    ]
    if not fallbacks:
        return hits
    names = ", ".join(dict.fromkeys(h.token for h in fallbacks))
    first = hybrid[0]
    merged = Hit(
        first.rule_id,
        first.family,
        first.usage,
        first.confidence,
        f"{first.what} (classical fallback: {names})",
        first.start,
        first.token,
        first.protocol,
    )
    return [merged if h is first else h for h in hits if h not in fallbacks]


def exact_string_hits(value: str, context: str, *, webcrypto: bool = False) -> list[Hit]:
    """Whole-string matches for code literals: JOSE algs and WebCrypto names."""
    value = value.strip()
    alg_ctx = bool(ALG_CONTEXT.search(context))
    if webcrypto and value in WEBCRYPTO_ALGS:
        prefer_jose = value in JOSE_ALGS and alg_ctx
        if not prefer_jose:
            family, usage = WEBCRYPTO_ALGS[value]
            webcrypto_ctx = re.search(r"(?i)name|subtle|importKey|generateKey|derive", context)
            conf = HIGH if webcrypto_ctx else MED
            return [Hit("js.webcrypto", family, usage, conf, f"WebCrypto {value}", 0, value)]
    if value in JOSE_ALGS:
        if value in JOSE_AMBIGUOUS and not alg_ctx:
            return []
        family, usage = JOSE_ALGS[value]
        conf = HIGH if alg_ctx else MED
        curve = JOSE_CURVES.get(value, "")
        return [Hit("jose.alg", family, usage, conf, f"JOSE alg {value}", 0, value, curve=curve)]
    return []


MAX_LITERAL_WORDS = 4
CONTEXT_CHARS = 160


def literal_context(text: str, start: int, end: int) -> str:
    """The source line around a string literal, clipped to a window.

    Keywords such as ``alg`` or ``ecdhCurve`` next to a literal decide whether
    an ambiguous value counts; clipping keeps minified one-line files cheap.
    """
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    return text[max(line_start, start - CONTEXT_CHARS) : min(line_end, end + CONTEXT_CHARS)]


def string_literal_hits(value: str, context: str, *, webcrypto: bool = False) -> list[Hit]:
    """All identifier hits for one string literal in source code."""
    if len(value) > 4000:
        return []
    hits = exact_string_hits(value, context, webcrypto=webcrypto)
    if len(value.split()) > MAX_LITERAL_WORDS:
        return hits  # prose (messages, help text) mentions algorithms without using them
    taken = {h.token for h in hits}
    hits.extend(h for h in scan_tokens(value, context, jose=False) if h.token not in taken)
    return hits


# ---------------------------------------------------------------------------
# JSON Web Keys
# ---------------------------------------------------------------------------


def classify_jwk(kty: str, fields: dict[str, str]) -> tuple[str, Usage, str, str] | None:
    """(family, usage, description, curve) for a JWK, from kty plus use/alg/crv."""
    use = fields.get("use", "").lower()
    alg = fields.get("alg", "")
    crv = fields.get("crv", "")
    if kty == "RSA":
        usage = JOSE_ALGS[alg][1] if alg in JOSE_ALGS else {"sig": S, "enc": K}.get(use, U)
        return "rsa", usage, "JWK with kty RSA", ""
    if kty == "EC":
        what = f"JWK with kty EC {crv}".rstrip()
        curve = curve_name(crv) if crv else JOSE_CURVES.get(alg, "")
        if alg.startswith("ES") or (not alg and use == "sig"):
            return "ecdsa", S, what, curve
        if alg.startswith("ECDH") or (not alg and use == "enc"):
            return "ecdh", K, what, curve
        return "ec", U, what, curve
    if kty == "OKP":
        if crv in ("Ed25519", "Ed448"):
            return "eddsa", S, f"JWK with kty OKP {crv}", ""
        if crv in ("X25519", "X448"):
            return "xdh", K, f"JWK with kty OKP {crv}", ""
        return "unspecified", U, "JWK with kty OKP", ""
    if kty == "AKP":
        upper = alg.upper()
        if upper.startswith("ML-DSA"):
            return "ml-dsa", S, f"JWK with kty AKP {alg}", ""
        if upper.startswith("ML-KEM"):
            return "ml-kem", K, f"JWK with kty AKP {alg}", ""
        if upper.startswith("SLH-DSA"):
            return "slh-dsa", S, f"JWK with kty AKP {alg}", ""
    return None


_JWK_FIELD = re.compile(r"""["']?(use|alg|crv)["']?\s*[:=]\s*["']?([A-Za-z0-9+_\-]+)""")


def jwk_fields(window: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for m in _JWK_FIELD.finditer(window):
        fields.setdefault(m.group(1), m.group(2))
    return fields


_JWK_KTY = re.compile(r"""["']?\bkty["']?\s*[:=]\s*["'`]?(RSA|EC|OKP|AKP)\b""")
_JWK_ALG_KEY = re.compile(r"""["']?\balg["']?\s*[:=]""")


def _jwk_window(text: str, pos: int) -> tuple[str, int]:
    """The JSON object around ``pos``, or a few lines around it for YAML-like text."""
    open_brace = text.rfind("{", max(0, pos - 3000), pos)
    close_brace = text.find("}", pos, pos + 6000)
    if open_brace != -1 and close_brace != -1 and "}" not in text[open_brace:pos]:
        return text[open_brace : close_brace + 1], open_brace
    start = pos
    for _ in range(6):
        start = text.rfind("\n", 0, max(start - 1, 0))
        if start <= 0:
            start = 0
            break
    end = pos
    for _ in range(8):
        nxt = text.find("\n", end + 1)
        if nxt == -1:
            end = len(text)
            break
        end = nxt
    return text[start:end], start


def detect_jwks(ctx: FileContext, text: str, index: LineIndex) -> set[int]:
    """Report JWK objects; return the lines whose ``alg`` member was folded in."""
    consumed: set[int] = set()
    if "kty" not in text:
        return consumed
    for m in _JWK_KTY.finditer(text):
        window, offset = _jwk_window(text, m.start())
        classified = classify_jwk(m.group(1), jwk_fields(window))
        if classified is None:
            continue
        family, usage, what, curve = classified
        line, col = index.position(m.start())
        rule = "pq.in-use" if family in PQ_FAMILY_NAMES else "jose.jwk"
        ctx.add(rule, family, usage, HIGH, line, col, what, curve=curve)
        for am in _JWK_ALG_KEY.finditer(window):
            consumed.add(index.position(offset + am.start())[0])
    return consumed

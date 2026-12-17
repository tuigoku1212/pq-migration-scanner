# pqscan: ignore-file  -- rule catalog and migration notes (algorithm names as text, not crypto use)
"""Rule catalog and migration hints.

A rule describes *where* a finding comes from (an API, a file format, an
identifier). The algorithm family and usage class live on each finding,
because one rule (say, "JOSE algorithm identifier") can report RS256 as an
RSA signature and ECDH-ES as an elliptic-curve key agreement.

The hints are deliberately conservative: they name standardised algorithms
(FIPS 203/204/205) and only mention library or protocol versions whose
post-quantum support is a matter of record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pq_migration_scanner.models import Status, Usage

if TYPE_CHECKING:
    from pq_migration_scanner.models import Finding


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str  # PascalCase, used as the SARIF reportingDescriptor name
    title: str
    description: str
    precision: str  # SARIF precision property: very-high | high | medium | low


_RULES = [
    Rule(
        "py.cryptography",
        "PythonCryptographyAsymmetric",
        "pyca/cryptography public-key API",
        "Calls or references into cryptography.hazmat.primitives.asymmetric "
        "(rsa, ec, dsa, dh, x25519, x448, ed25519, ed448, RSA padding) and "
        "public/private key loading, resolved through the file's imports.",
        "high",
    ),
    Rule(
        "py.pycryptodome",
        "PythonPyCryptodome",
        "PyCryptodome public-key API",
        "Crypto.PublicKey.RSA/ECC/DSA, Crypto.Cipher.PKCS1_OAEP/PKCS1_v1_5, "
        "Crypto.Signature.* and Crypto.Protocol.DH (also the Cryptodome namespace).",
        "high",
    ),
    Rule(
        "py.rsa",
        "PythonRsaPackage",
        "python-rsa package",
        "Key generation, encryption and signing with the pure-Python rsa package.",
        "high",
    ),
    Rule(
        "py.paramiko",
        "PythonParamiko",
        "paramiko SSH key and key-exchange classes",
        "paramiko RSAKey/DSSKey/ECDSAKey/Ed25519Key and the kex_* key-exchange modules.",
        "high",
    ),
    Rule(
        "py.jwt",
        "PythonJwtAlgorithms",
        "PyJWT / python-jose algorithm classes",
        "jwt.algorithms.RSAAlgorithm and friends, python-jose key backends.",
        "high",
    ),
    Rule(
        "py.libs",
        "PythonOtherLibraries",
        "Other Python public-key libraries",
        "python-ecdsa, PyNaCl public-key boxes and signing keys, pyOpenSSL key types.",
        "high",
    ),
    Rule(
        "py.ssl",
        "PythonSslEcdhCurve",
        "ssl.SSLContext.set_ecdh_curve",
        "Explicit classical ECDH curve for a Python TLS context.",
        "high",
    ),
    Rule(
        "py.import",
        "PythonImportOnly",
        "Import of a public-key module without a recognised call",
        "The module is imported but none of its uses matched a more specific rule; "
        "the algorithm family is known from the module, the operation is not.",
        "medium",
    ),
    Rule(
        "js.node-crypto",
        "NodeCrypto",
        "Node.js crypto public-key API",
        "generateKeyPair(Sync), createSign/createVerify, createECDH, "
        "Diffie-Hellman groups, publicEncrypt/privateDecrypt and one-shot sign/verify.",
        "high",
    ),
    Rule(
        "js.webcrypto",
        "WebCryptoAlgorithm",
        "WebCrypto algorithm name",
        "RSA-OAEP, RSA-PSS, RSASSA-PKCS1-v1_5, ECDSA, ECDH, Ed25519 and X25519 "
        "algorithm identifiers as used with crypto.subtle.",
        "medium",
    ),
    Rule(
        "js.libs",
        "JavaScriptLibraries",
        "Other JavaScript public-key libraries",
        "node-forge, node-rsa, elliptic, tweetnacl and @noble/curves calls.",
        "medium",
    ),
    Rule(
        "go.stdlib",
        "GoStandardLibrary",
        "Go standard library public-key packages",
        "crypto/rsa, crypto/ecdsa, crypto/ecdh, crypto/elliptic, crypto/ed25519, "
        "crypto/dsa and the RSA/EC helpers of crypto/x509.",
        "high",
    ),
    Rule(
        "go.tls",
        "GoTlsIdentifiers",
        "Go crypto/tls curves, cipher suites and signature schemes",
        "tls.CurveP256/P384/P521, tls.X25519, ECDHE and RSA key-exchange cipher "
        "suites, RSA/ECDSA/Ed25519 signature schemes.",
        "high",
    ),
    Rule(
        "go.tls-curve-preferences",
        "GoTlsCurvePreferences",
        "Go tls.Config.CurvePreferences without a hybrid group",
        "An explicit CurvePreferences list replaces Go's defaults. Since Go 1.24 "
        "the defaults include the hybrid X25519MLKEM768 group; a list without it "
        "opts out of post-quantum key exchange.",
        "high",
    ),
    Rule(
        "go.x-crypto",
        "GoXCrypto",
        "golang.org/x/crypto public-key packages",
        "x/crypto/ssh key handling and algorithm names, curve25519, nacl/box and nacl/sign.",
        "high",
    ),
    Rule(
        "go.jwt",
        "GoJose",
        "Go JWT/JOSE algorithm identifiers",
        "golang-jwt SigningMethod* and go-jose algorithm constants.",
        "high",
    ),
    Rule(
        "go.import",
        "GoImportOnly",
        "Import of a Go public-key package without a recognised call",
        "The package is imported (and therefore used) but only through types or "
        "functions the scanner does not classify.",
        "medium",
    ),
    Rule(
        "java.jca",
        "JavaCryptographyArchitecture",
        "Java JCA getInstance algorithm",
        "KeyPairGenerator, KeyFactory, Signature, KeyAgreement, Cipher and KEM "
        "getInstance calls and key-generation parameter specs (high confidence), and "
        'string literals that are exactly a standard JCA name such as "RSA" or '
        '"SHA256withECDSA" (medium confidence: the name may reach getInstance '
        "through a variable).",
        "high",
    ),
    Rule(
        "java.bouncycastle",
        "JavaBouncyCastle",
        "Bouncy Castle lightweight API",
        "Construction of Bouncy Castle RSA/EC/DSA/DH/Ed25519/X25519 engines, "
        "signers, agreements and key-pair generators.",
        "high",
    ),
    Rule(
        "java.jose",
        "JavaJose",
        "Java JWT/JOSE algorithm identifiers",
        "jjwt, Nimbus JOSE+JWT and java-jwt algorithm constants and factories.",
        "high",
    ),
    Rule(
        "jose.alg",
        "JoseAlgorithm",
        "JWT/JOSE algorithm identifier",
        "RS256/PS256/ES256/EdDSA signatures and RSA-OAEP/ECDH-ES key management "
        "as string literals or configuration values.",
        "medium",
    ),
    Rule(
        "jose.jwk",
        "JsonWebKey",
        "JSON Web Key with a classical key type",
        "JWK/JWKS objects with kty RSA, EC or OKP (Ed25519/X25519).",
        "high",
    ),
    Rule(
        "ssh.algorithm",
        "SshAlgorithmName",
        "SSH algorithm name",
        "SSH key-exchange and host/user key algorithm names (diffie-hellman-*, "
        "ecdh-sha2-*, curve25519-sha256, ssh-rsa, ecdsa-sha2-*, ssh-ed25519).",
        "high",
    ),
    Rule(
        "tls.cipher-suite",
        "TlsCipherSuite",
        "TLS cipher suite with classical key exchange",
        "OpenSSL- or IANA-style cipher suite names whose key exchange is ECDHE, "
        "DHE or RSA key transport.",
        "high",
    ),
    Rule(
        "tls.groups",
        "TlsGroups",
        "TLS groups/curves configuration",
        "Classical key-exchange groups (X25519, P-256, ffdhe*) in curve or group "
        "settings such as ssl_ecdh_curve, Groups or ecdhCurve.",
        "high",
    ),
    Rule(
        "ec.curve",
        "EllipticCurveName",
        "Named elliptic curve",
        "A curve named on its own in a string, configuration value or library constant: "
        "P-256 under any of its names (secp256r1, prime256v1, nistp256, NIST P-256, OID "
        "1.2.840.10045.3.1.7), the other NIST curves, secp256k1 and brainpool, and constants "
        "such as ECDSA_P256, ECDH_P256 or ECC_NIST_P256. Short names such as P-256 also need "
        "a curve or key-type keyword on the line. The curve is reported under one name: P-256 "
        "for all of the aliases above. Where an API on the same line says more, its finding is "
        "kept and carries the curve instead.",
        "medium",
    ),
    Rule(
        "key.pem",
        "PemKeyMaterial",
        "PEM/DER key or parameters in the repository",
        "Private keys, public keys and DH/EC parameters. Only the key type is "
        "reported; key material is never printed or stored.",
        "very-high",
    ),
    Rule(
        "key.certificate",
        "X509Certificate",
        "X.509 certificate or CSR with a classical public key",
        "The subject public key algorithm is read from the certificate's DER encoding.",
        "very-high",
    ),
    Rule(
        "key.openssh-public",
        "OpenSshPublicKey",
        "OpenSSH public key",
        "authorized_keys / known_hosts / .pub style lines (ssh-rsa, ecdsa-sha2-*, ssh-ed25519).",
        "very-high",
    ),
    Rule(
        "pq.disabled",
        "PostQuantumDisabled",
        "Hybrid post-quantum key exchange switched off",
        "GODEBUG tlsmlkem=0 (or the older tlskyber=0) disables Go's default hybrid key exchange.",
        "high",
    ),
    Rule(
        "pq.in-use",
        "PostQuantumInUse",
        "Post-quantum or hybrid algorithm already in use",
        "ML-KEM, ML-DSA, SLH-DSA or a hybrid group such as X25519MLKEM768. "
        "Reported as a positive finding (severity info).",
        "high",
    ),
]

RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}


# ---------------------------------------------------------------------------
# Migration hints
# ---------------------------------------------------------------------------

HINTS: dict[str, str] = {
    "key-exchange": (
        "Key exchange is the most urgent case: data recorded today can be decrypted "
        "once a large quantum computer exists (harvest now, decrypt later). Plan a move "
        "to ML-KEM (FIPS 203), typically ML-KEM-768, combined with the current "
        "algorithm as a hybrid during the transition where the protocol supports it."
    ),
    "rsa-encryption": (
        "RSA encryption here is key transport, which shares the harvest-now, "
        "decrypt-later exposure of key exchange. Replace it with a KEM-based design "
        "using ML-KEM (FIPS 203, typically ML-KEM-768) plus a KDF and an AEAD, "
        "ideally as a hybrid with a classical KEM during the transition."
    ),
    "tls": (
        "TLS key exchange with classical groups or suites only. Where both ends "
        "support it, offer the hybrid group X25519MLKEM768 (ML-KEM-768 combined with "
        "X25519) ahead of the classical groups; recent TLS stacks such as Go 1.24+ "
        "and OpenSSL 3.5+ support it."
    ),
    "go-curve-preferences": (
        "An explicit CurvePreferences list replaces Go's defaults. Since Go 1.24 the "
        "default list (CurvePreferences left nil) includes the hybrid X25519MLKEM768; "
        "add tls.X25519MLKEM768 to this list, or drop the list, to keep post-quantum "
        "key exchange."
    ),
    "signature": (
        "Signature or authentication. Plan for ML-DSA (FIPS 204, e.g. ML-DSA-65), or "
        "SLH-DSA (FIPS 205) where conservative hash-based signatures fit. For X.509 and "
        "TLS, follow your PKI's support for ML-DSA and composite or hybrid certificates. "
        "Less urgent than key exchange because forging needs a quantum computer at the "
        "time of use, but long-lived keys (roots, firmware and code signing) need the "
        "most lead time."
    ),
    "unknown": (
        "The use of this key is not visible here (for example key generation or "
        "loading). Find where it is used: key exchange or encryption moves to ML-KEM "
        "(FIPS 203), signatures move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
    ),
    "jose": (
        "JWT/JOSE algorithm. At the time of writing, post-quantum JOSE/COSE algorithms "
        "(ML-DSA for JWS, ML-KEM for JWE) are IETF drafts and library support is "
        "limited. Keep algorithm agility (no hard-coded alg, keys rotated through "
        "kid/JWKS) so the switch is a configuration change; JWE encryption is the more "
        "urgent half."
    ),
    "ssh": (
        "SSH. OpenSSH 9.0+ uses the hybrid sntrup761x25519-sha512 key exchange by "
        "default and OpenSSH 9.9 added mlkem768x25519-sha256; prefer these in "
        "KexAlgorithms. Host and user keys are signatures; post-quantum SSH signature "
        "algorithms are still at the draft stage, so keep an inventory and make key "
        "rotation easy."
    ),
    "pq-ready": (
        "Post-quantum or hybrid algorithm already in use. Nothing to migrate here; "
        "keep classical fallbacks only as long as peers need them."
    ),
    "pq-disabled": (
        "Hybrid post-quantum key exchange is switched off here. Remove the setting "
        "once the compatibility issue that required it is resolved."
    ),
}

_JOSE_RULES = frozenset({"jose.alg", "jose.jwk", "py.jwt", "go.jwt", "java.jose"})
_SSH_RULES = frozenset({"ssh.algorithm", "key.openssh-public", "py.paramiko"})
_TLS_RULES = frozenset({"tls.cipher-suite", "tls.groups", "go.tls", "py.ssl"})


def hint_for(finding: Finding) -> tuple[str, str]:
    """Pick the migration note for a finding. Returns (hint_id, text)."""
    hint_id = _hint_id(finding)
    return hint_id, HINTS[hint_id]


def _hint_id(f: Finding) -> str:
    if f.status == Status.PQ_READY:
        return "pq-ready"
    if f.rule_id == "pq.disabled":
        return "pq-disabled"
    if f.rule_id == "go.tls-curve-preferences":
        return "go-curve-preferences"
    if f.rule_id in _JOSE_RULES:
        return "jose"
    if f.rule_id in _SSH_RULES or f.extra.get("protocol") == "ssh":
        return "ssh"
    if f.rule_id in _TLS_RULES and f.usage == Usage.KEY_EXCHANGE:
        return "tls"
    if f.usage == Usage.KEY_EXCHANGE:
        return "rsa-encryption" if f.family == "rsa" else "key-exchange"
    if f.usage == Usage.SIGNATURE:
        return "signature"
    return "unknown"

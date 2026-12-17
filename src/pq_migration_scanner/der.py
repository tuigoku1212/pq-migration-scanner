# pqscan: ignore-file  -- OID and key-type tables: algorithm names here are data, not crypto use
"""Just enough DER and SSH wire-format parsing to name a key's algorithm.

Only algorithm identifiers are read: the OID in an AlgorithmIdentifier, the
named curve next to it, or the key-type string at the start of an SSH key
blob. Key material is never copied out of the buffers, returned or logged.
Every function returns None on input it does not understand.
"""

from __future__ import annotations

import struct

# OID -> (family, usage hint, display name). Usage hint "" means "from context".
KEY_OIDS: dict[str, tuple[str, str, str]] = {
    "1.2.840.113549.1.1.1": ("rsa", "", "RSA"),
    "1.2.840.113549.1.1.10": ("rsa", "signature", "RSASSA-PSS"),
    "1.2.840.113549.1.1.7": ("rsa", "key-exchange", "RSAES-OAEP"),
    "1.2.840.10045.2.1": ("ec", "", "EC"),
    "1.3.132.1.12": ("ecdh", "key-exchange", "ECDH"),
    "1.3.132.1.13": ("ecdh", "key-exchange", "ECMQV"),
    "1.3.101.110": ("xdh", "key-exchange", "X25519"),
    "1.3.101.111": ("xdh", "key-exchange", "X448"),
    "1.3.101.112": ("eddsa", "signature", "Ed25519"),
    "1.3.101.113": ("eddsa", "signature", "Ed448"),
    "1.2.840.10040.4.1": ("dsa", "signature", "DSA"),
    "1.2.840.113549.1.3.1": ("dh", "key-exchange", "DH"),
    "1.2.840.10046.2.1": ("dh", "key-exchange", "DH (X9.42)"),
    # FIPS 203 / 204 / 205 (NIST CSOR registrations)
    "2.16.840.1.101.3.4.4.1": ("ml-kem", "key-exchange", "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ml-kem", "key-exchange", "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ml-kem", "key-exchange", "ML-KEM-1024"),
    "2.16.840.1.101.3.4.3.17": ("ml-dsa", "signature", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ml-dsa", "signature", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ml-dsa", "signature", "ML-DSA-87"),
    **{f"2.16.840.1.101.3.4.3.{n}": ("slh-dsa", "signature", "SLH-DSA") for n in range(20, 32)},
}

CURVE_OIDS: dict[str, str] = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

_SEQUENCE = 0x30
_OID = 0x06
_INTEGER = 0x02


class _DerError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end) for the element at ``pos``."""
    if pos + 2 > len(data):
        raise _DerError("truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise _DerError("multi-byte tag")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise _DerError("bad length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise _DerError("overrun")
    return tag, pos, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tag, vstart, vend = _tlv(data, pos)
        out.append((tag, vstart, vend))
        pos = vend
        if len(out) > 64:
            raise _DerError("too many children")
    return out


def _oid(data: bytes, start: int, end: int) -> str:
    raw = data[start:end]
    if not raw:
        raise _DerError("empty oid")
    first = raw[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _algorithm_identifier(data: bytes, start: int, end: int) -> tuple[str, str | None]:
    """Parse AlgorithmIdentifier ::= SEQUENCE { OID, params } -> (oid, curve_oid)."""
    kids = _children(data, start, end)
    if not kids or kids[0][0] != _OID:
        raise _DerError("no oid")
    oid = _oid(data, kids[0][1], kids[0][2])
    curve = None
    if len(kids) > 1 and kids[1][0] == _OID:
        curve = _oid(data, kids[1][1], kids[1][2])
    return oid, curve


def _top(data: bytes) -> tuple[int, int]:
    tag, start, end = _tlv(data, 0)
    if tag != _SEQUENCE:
        raise _DerError("not a sequence")
    return start, end


def _spki(data: bytes, start: int, end: int) -> tuple[str, str | None]:
    kids = _children(data, start, end)
    if not kids or kids[0][0] != _SEQUENCE:
        raise _DerError("no algorithm")
    return _algorithm_identifier(data, kids[0][1], kids[0][2])


def spki_algorithm(der: bytes) -> tuple[str, str | None] | None:
    """SubjectPublicKeyInfo (PEM "PUBLIC KEY")."""
    try:
        start, end = _top(der)
        return _spki(der, start, end)
    except _DerError:
        return None


def pkcs8_algorithm(der: bytes) -> tuple[str, str | None] | None:
    """PrivateKeyInfo / OneAsymmetricKey (PEM "PRIVATE KEY")."""
    try:
        start, end = _top(der)
        kids = _children(der, start, end)
        if len(kids) < 2 or kids[0][0] != _INTEGER or kids[1][0] != _SEQUENCE:
            return None
        return _algorithm_identifier(der, kids[1][1], kids[1][2])
    except _DerError:
        return None


def certificate_algorithm(der: bytes) -> tuple[str, str | None] | None:
    """Subject public key algorithm of an X.509 certificate."""
    try:
        start, end = _top(der)
        kids = _children(der, start, end)
        if not kids or kids[0][0] != _SEQUENCE:
            return None
        tbs = _children(der, kids[0][1], kids[0][2])
        offset = 1 if tbs and tbs[0][0] == 0xA0 else 0  # optional [0] version
        # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        if len(tbs) < offset + 6:
            return None
        tag, s, e = tbs[offset + 5]
        if tag != _SEQUENCE:
            return None
        return _spki(der, s, e)
    except _DerError:
        return None


def csr_algorithm(der: bytes) -> tuple[str, str | None] | None:
    """Subject public key algorithm of a PKCS#10 certification request."""
    try:
        start, end = _top(der)
        kids = _children(der, start, end)
        if not kids or kids[0][0] != _SEQUENCE:
            return None
        info = _children(der, kids[0][1], kids[0][2])
        # version, subject, subjectPKInfo, attributes
        if len(info) < 3 or info[2][0] != _SEQUENCE:
            return None
        return _spki(der, info[2][1], info[2][2])
    except _DerError:
        return None


def ec_private_key_curve(der: bytes) -> str | None:
    """Named curve of a SEC 1 ECPrivateKey (PEM "EC PRIVATE KEY")."""
    try:
        start, end = _top(der)
        for tag, s, e in _children(der, start, end):
            if tag == 0xA0:
                inner = _children(der, s, e)
                if inner and inner[0][0] == _OID:
                    return _oid(der, inner[0][1], inner[0][2])
    except _DerError:
        return None
    return None


def ec_parameters_curve(der: bytes) -> str | None:
    """Named curve of ECParameters (PEM "EC PARAMETERS", as written by openssl ecparam)."""
    try:
        tag, start, end = _tlv(der, 0)
        return _oid(der, start, end) if tag == _OID else None
    except _DerError:
        return None


def describe_oid(oid: str, curve: str | None) -> tuple[str, str, str] | None:
    """(family, usage hint, display name) for a key algorithm OID."""
    info = KEY_OIDS.get(oid)
    if info is None:
        return None
    family, usage, name = info
    if curve and curve in CURVE_OIDS:
        name = f"{name} {CURVE_OIDS[curve]}"
    return family, usage, name


# ---------------------------------------------------------------------------
# SSH wire format
# ---------------------------------------------------------------------------

_OPENSSH_MAGIC = b"openssh-key-v1\x00"


def _ssh_string(data: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(data):
        raise _DerError("truncated")
    (length,) = struct.unpack(">I", data[pos : pos + 4])
    if length > len(data) - pos - 4:
        raise _DerError("overrun")
    return data[pos + 4 : pos + 4 + length], pos + 4 + length


def ssh_blob_key_type(blob: bytes) -> str | None:
    """Key type at the start of an SSH public key blob ("ssh-rsa", ...)."""
    try:
        name, _ = _ssh_string(blob, 0)
    except _DerError:
        return None
    if not name or len(name) > 64 or not name.isascii():
        return None
    return name.decode("ascii")


def openssh_private_key_type(data: bytes) -> str | None:
    """Key type of an "OPENSSH PRIVATE KEY" body, read from its public half."""
    if not data.startswith(_OPENSSH_MAGIC):
        return None
    try:
        pos = len(_OPENSSH_MAGIC)
        _cipher, pos = _ssh_string(data, pos)
        _kdf, pos = _ssh_string(data, pos)
        _kdf_options, pos = _ssh_string(data, pos)
        if pos + 4 > len(data):
            return None
        pos += 4  # number of keys
        public_blob, _ = _ssh_string(data, pos)
    except _DerError:
        return None
    return ssh_blob_key_type(public_blob)

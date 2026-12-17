"""Key files, certificates and SSH keys.

Every key here is generated at test time and thrown away with the temporary
directory; none is committed. PEM armour is assembled from pieces so the
repository never contains a literal private-key header.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.x509.oid import NameOID

from conftest import run_scan
from pq_migration_scanner import der
from pq_migration_scanner.report.cbom import render_cbom
from pq_migration_scanner.report.json_report import render_json
from pq_migration_scanner.report.sarif import render_sarif
from pq_migration_scanner.report.text import render_text

DASH = "-" * 5
PEM = serialization.Encoding.PEM


def armour(label: str, body: str) -> str:
    return f"{DASH}BEGIN {label}{DASH}\n{body}\n{DASH}END {label}{DASH}\n"


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _cert(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.invalid")])
    now = dt.datetime.now(dt.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def key_dir(tmp_path_factory, rsa_key, ec_key) -> Path:
    d = tmp_path_factory.mktemp("keys")
    no_enc = serialization.NoEncryption()
    trad = serialization.PrivateFormat.TraditionalOpenSSL
    pkcs8 = serialization.PrivateFormat.PKCS8
    spki = serialization.PublicFormat.SubjectPublicKeyInfo

    (d / "rsa_pkcs1.pem").write_bytes(rsa_key.private_bytes(PEM, trad, no_enc))
    (d / "ec_sec1.key").write_bytes(ec_key.private_bytes(PEM, trad, no_enc))
    ed = ed25519.Ed25519PrivateKey.generate()
    (d / "ed25519_pkcs8.pem").write_bytes(ed.private_bytes(PEM, pkcs8, no_enc))
    xpub = x25519.X25519PrivateKey.generate().public_key()
    (d / "x25519_public.pem").write_bytes(xpub.public_bytes(PEM, spki))
    (d / "encrypted.pem").write_bytes(
        rsa_key.private_bytes(PEM, pkcs8, serialization.BestAvailableEncryption(b"test-only"))
    )
    openssh = ed.private_bytes(PEM, serialization.PrivateFormat.OpenSSH, no_enc)
    (d / "id_ed25519").write_bytes(openssh)
    ssh_pub = rsa_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    (d / "authorized_keys").write_text(ssh_pub.decode() + " someone@example.invalid\n")

    cert = _cert(ec_key)
    (d / "server.crt").write_bytes(cert.public_bytes(PEM))
    (d / "server.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr.invalid")]))
        .sign(rsa_key, hashes.SHA256())
    )
    (d / "request.csr").write_bytes(csr.public_bytes(PEM))

    # A public key embedded in source code with escaped newlines.
    rsa_pub = rsa_key.public_key().public_bytes(PEM, spki).decode()
    escaped = rsa_pub.strip().replace("\n", "\\n")
    (d / "embedded.py").write_text(f'PUBLIC_KEY = "{escaped}"\n')
    return d


def _one(result, name: str):
    found = [f for f in result.findings if Path(f.path).name == name]
    assert len(found) == 1, found
    return found[0]


@pytest.mark.parametrize(
    ("name", "rule", "family", "usage", "text"),
    [
        ("rsa_pkcs1.pem", "key.pem", "rsa", "unknown", "RSA private key"),
        ("ec_sec1.key", "key.pem", "ec", "unknown", "P-256"),
        ("ed25519_pkcs8.pem", "key.pem", "eddsa", "signature", "Ed25519 private key"),
        ("x25519_public.pem", "key.pem", "xdh", "key-exchange", "X25519 public key"),
        ("encrypted.pem", "key.pem", "unspecified", "unknown", "encrypted"),
        ("id_ed25519", "key.pem", "eddsa", "signature", "ssh-ed25519"),
        ("authorized_keys", "key.openssh-public", "rsa", "signature", "ssh-rsa"),
        ("server.crt", "key.certificate", "ecdsa", "signature", "EC P-256"),
        ("server.der", "key.certificate", "ecdsa", "signature", "EC P-256"),
        ("request.csr", "key.certificate", "rsa", "signature", "RSA"),
        ("embedded.py", "key.pem", "rsa", "unknown", "RSA public key"),
    ],
)
def test_key_types(key_dir, name, rule, family, usage, text) -> None:
    finding = _one(run_scan(key_dir), name)
    assert (finding.rule_id, finding.family, str(finding.usage)) == (rule, family, usage)
    assert text in finding.message


@pytest.mark.parametrize(
    ("name", "curve"),
    [
        ("ec_sec1.key", "P-256"),
        ("server.crt", "P-256"),
        ("server.der", "P-256"),
        ("rsa_pkcs1.pem", None),
        ("ed25519_pkcs8.pem", None),
        ("authorized_keys", None),
    ],
)
def test_key_curve(key_dir, name, curve) -> None:
    assert _one(run_scan(key_dir), name).curve == curve


def test_p256_in_every_key_format_has_one_name(tmp_path, ec_key) -> None:
    import base64

    no_enc = serialization.NoEncryption()
    public = ec_key.public_key()
    (tmp_path / "pkcs8.pem").write_bytes(
        ec_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, no_enc)
    )
    (tmp_path / "spki.pem").write_bytes(
        public.public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    (tmp_path / "id_ecdsa").write_bytes(
        ec_key.private_bytes(PEM, serialization.PrivateFormat.OpenSSH, no_enc)
    )
    (tmp_path / "id_ecdsa.pub").write_bytes(
        public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    )
    # ECParameters as written by "openssl ecparam -name prime256v1": just the curve OID.
    params = _der(0x06, bytes.fromhex("2a8648ce3d030107"))  # 1.2.840.10045.3.1.7
    assert der.ec_parameters_curve(params) == "1.2.840.10045.3.1.7"
    (tmp_path / "ecparams.pem").write_text(
        armour("EC PARAMETERS", base64.b64encode(params).decode())
    )
    k1 = ec.generate_private_key(ec.SECP256K1())
    (tmp_path / "k1.pem").write_bytes(
        k1.private_bytes(PEM, serialization.PrivateFormat.PKCS8, no_enc)
    )

    result = run_scan(tmp_path)
    assert len(result.findings) == 6
    assert {Path(f.path).name: f.curve for f in result.findings} == {
        "pkcs8.pem": "P-256",
        "spki.pem": "P-256",
        "id_ecdsa": "P-256",
        "id_ecdsa.pub": "P-256",
        "ecparams.pem": "P-256",
        "k1.pem": "secp256k1",
    }
    assert "EC domain parameters P-256" in _one(result, "ecparams.pem").message


def test_pem_snippet_is_a_label(key_dir) -> None:
    finding = _one(run_scan(key_dir), "rsa_pkcs1.pem")
    assert finding.snippet == "PEM block: RSA PRIVATE KEY"
    assert finding.confidence == "high"


def test_ssh_public_key_snippet_drops_blob_and_comment(key_dir) -> None:
    finding = _one(run_scan(key_dir), "authorized_keys")
    assert finding.snippet == "ssh-rsa <key redacted>"
    assert finding.confidence == "high"  # the blob's embedded type matched the line


def _pem_bodies(directory: Path) -> list[str]:
    lines: list[str] = []
    for path in directory.iterdir():
        text = path.read_text(errors="ignore").replace("\\n", "\n")
        for line in text.splitlines():
            line = line.strip().strip('"')
            if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", line):
                lines.append(line)
        for m in re.finditer(r"AAAA[A-Za-z0-9+/=]{16,}", text):
            lines.append(m.group())
    return lines


def test_no_key_material_in_any_output(key_dir) -> None:
    result = run_scan(key_dir)
    outputs = [
        render_text(result),
        render_json(result),
        render_sarif(result),
        render_cbom(result),
    ]
    bodies = _pem_bodies(key_dir)
    assert len(bodies) > 20  # sanity: the generated files really contain key data
    for body in bodies:
        for chunk in (body[:16], body[-16:]):
            for out in outputs:
                assert chunk not in out
    assert "someone@example.invalid" not in "".join(outputs)


def _der(tag: int, body: bytes) -> bytes:
    assert len(body) < 128
    return bytes([tag, len(body)]) + body


def test_post_quantum_public_key_is_reported_as_ready(tmp_path) -> None:
    oid = bytes.fromhex("608648016503040402")  # 2.16.840.1.101.3.4.4.2 = ML-KEM-768
    spki = _der(0x30, _der(0x30, _der(0x06, oid)) + _der(0x03, b"\x00fake-public-key"))
    assert der.spki_algorithm(spki) == ("2.16.840.1.101.3.4.4.2", None)
    import base64

    (tmp_path / "kem.pem").write_text(armour("PUBLIC KEY", base64.b64encode(spki).decode()))
    finding = _one(run_scan(tmp_path), "kem.pem")
    assert finding.family == "ml-kem"
    assert finding.status == "pq-ready"
    assert finding.severity == "info"
    assert "ML-KEM-768" in finding.message


@pytest.mark.parametrize(
    ("label", "family", "usage", "confidence"),
    [
        ("DH PARAMETERS", "dh", "key-exchange", "high"),
        ("EC PARAMETERS", "ec", "unknown", "medium"),
        ("PRIVATE KEY", "unspecified", "unknown", "medium"),
        ("CERTIFICATE", "unspecified", "signature", "medium"),
        ("OPENSSH PRIVATE KEY", "unspecified", "signature", "medium"),
        ("PGP PUBLIC KEY BLOCK", "unspecified", "unknown", "medium"),
    ],
)
def test_truncated_fake_bodies_fall_back_to_the_label(
    tmp_path, label, family, usage, confidence
) -> None:
    (tmp_path / "fake.pem").write_text(armour(label, "MIIBfakeTRUNCATEDbody=="))
    finding = _one(run_scan(tmp_path), "fake.pem")
    assert (finding.family, str(finding.usage), str(finding.confidence)) == (
        family,
        usage,
        confidence,
    )


def test_unknown_pem_labels_are_ignored(tmp_path) -> None:
    (tmp_path / "crl.pem").write_text(armour("X509 CRL", "MIIBfake"))
    assert run_scan(tmp_path).findings == []


def test_der_parsers_reject_garbage() -> None:
    for blob in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x06\x00", bytes(range(64))):
        assert der.spki_algorithm(blob) is None
        assert der.pkcs8_algorithm(blob) is None
        assert der.certificate_algorithm(blob) is None
        assert der.csr_algorithm(blob) is None
        assert der.openssh_private_key_type(blob) is None
        assert der.ssh_blob_key_type(blob) is None


def test_json_output_has_no_key_bytes(key_dir) -> None:
    document = json.loads(render_json(run_scan(key_dir)))
    for finding in document["findings"]:
        assert set(finding) >= {"rule_id", "family", "usage", "path", "line", "snippet"}
        assert len(finding["snippet"]) <= 160


def test_pem_key_quoted_in_a_doc_comment(tmp_path, ec_key) -> None:
    pem = ec_key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    commented = "".join(f" * {line}\n" for line in pem.decode().splitlines())
    (tmp_path / "import.ts").write_text(f"/**\n * Example:\n{commented} */\nexport {{}}\n")
    finding = _one(run_scan(tmp_path), "import.ts")
    assert (finding.family, finding.confidence) == ("ec", "high")
    assert "documentation example" in finding.message


def test_bare_pem_headers_in_code(tmp_path) -> None:
    (tmp_path / "check.js").write_text(
        f"if (s.indexOf('{DASH}BEGIN PUBLIC KEY{DASH}') !== 0) throw new Error()\n"
    )
    (tmp_path / "load.py").write_text(
        f'if data.startswith(b"{DASH}BEGIN RSA PRIVATE KEY{DASH}"):\n    pass\n'
    )
    result = run_scan(tmp_path)
    assert [f.path for f in result.findings] == ["load.py"]  # the generic label says nothing
    (finding,) = result.findings
    assert (finding.family, finding.confidence) == ("rsa", "medium")
    assert "header without a key body" in finding.message


def test_pem_split_across_concatenated_string_literals(tmp_path) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pieces = "\n".join(f"  '{line}\\n' +" for line in pem.decode().splitlines())
    (tmp_path / "fixtures.ts").write_text(f"export const pkcs8 =\n{pieces}\n  ''\n")
    finding = _one(run_scan(tmp_path), "fixtures.ts")
    assert (finding.family, finding.confidence) == ("eddsa", "high")

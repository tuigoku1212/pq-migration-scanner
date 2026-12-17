"""Curve names: every spelling of P-256 is reported as "P-256", and only P-256 is.

The per-language fixtures (``p256_aliases.*``) check the same names in context;
this file checks the name normalisation on its own, including near misses.
"""

from __future__ import annotations

import json

import pytest

from conftest import run_scan
from pq_migration_scanner.detectors.common import curve_name
from pq_migration_scanner.report.cbom import build_cbom
from pq_migration_scanner.report.json_report import render_json
from pq_migration_scanner.report.sarif import build_sarif
from pq_migration_scanner.report.text import render_text

P256_NAMES = [
    "P-256",
    "P256",
    "p256",
    "NIST P-256",
    "secp256r1",
    "SECP256R1",
    "prime256v1",
    "nistp256",
    "NIST256p",
    "1.2.840.10045.3.1.7",
    "ES256",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ecdh-sha2-nistp256",
    "ECDSA_P256",
    "ECDH_P256",
    "ECDSA_P256_SHA256",
    "ECC_NIST_P256",
    "EC_SIGN_P256_SHA256",
    "NIST_P256",
    "ecdsa-p256",
    "CurveP256",
    "ECDSAWithP256AndSHA256",
    "KeyAlgoECDSA256",
    "KeyExchangeECDHP256",
    "elliptic.P256",
]


@pytest.mark.parametrize("name", P256_NAMES)
def test_every_p256_alias_has_one_name(name) -> None:
    assert curve_name(name) == "P-256"


@pytest.mark.parametrize(
    ("name", "curve"),
    [
        # Other curves keep their own name.
        ("secp256k1", "secp256k1"),
        ("ES256K", "secp256k1"),
        ("ECDSA256K", "secp256k1"),
        ("ECC_SECG_P256K1", "secp256k1"),
        ("EC_SIGN_SECP256K1_SHA256", "secp256k1"),
        ("1.3.132.0.10", "secp256k1"),
        ("brainpoolP256r1", "brainpoolP256r1"),
        ("BrainpoolP256R1", "brainpoolP256r1"),
        ("sm2p256v1", ""),
        ("FRP256v1", ""),
        ("secp384r1", "P-384"),
        ("ES384", "P-384"),
        ("ES512", "P-521"),
        ("nistp521", "P-521"),
        # Not a curve at all.
        ("SHA-256", ""),
        ("P-2560", ""),
        ("PS256", ""),
        ("rsa-sha2-256", ""),
        ("ECDSA_SHA_256", ""),
        ("ECDSAWithSHA256", ""),
        ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", ""),
        ("X25519", ""),
        ("curve25519-sha256", ""),
    ],
)
def test_lookalikes_are_not_p256(name, curve) -> None:
    assert curve_name(name) == curve


def test_aliases_add_up_to_one_curve_in_every_format(tmp_path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve prime256v1;\n")
    (tmp_path / "openssl.cnf").write_text("Groups = P-256\n")
    (tmp_path / "server.go").write_text(
        'package x\n\nimport "crypto/tls"\n\nvar g = tls.CurveP256\n'
    )
    (tmp_path / "rsa.go").write_text(
        'package x\n\nimport "crypto/rsa"\n\nvar k = rsa.GenerateKey\n'
    )
    result = run_scan(tmp_path)
    ecdh = [f for f in result.findings if f.family == "ecdh"]
    assert len(ecdh) == 3
    assert {f.curve for f in ecdh} == {"P-256"}

    findings = json.loads(render_json(result))["findings"]
    assert {f["path"]: f["curve"] for f in findings} == {
        "nginx.conf": "P-256",
        "openssl.cnf": "P-256",
        "server.go": "P-256",
        "rsa.go": None,
    }

    sarif = [
        r for r in build_sarif(result)["runs"][0]["results"] if r["properties"]["family"] == "ecdh"
    ]
    assert {r["properties"]["curve"] for r in sarif} == {"P-256"}
    assert all("ECDH, curve P-256, key-exchange:" in r["message"]["text"] for r in sarif)

    by_ref = {c["bom-ref"]: c for c in build_cbom(result)["components"]}
    p256 = by_ref["crypto/algorithm/ecdh/key-agree/P-256"]
    assert p256["name"] == "ECDH P-256"
    assert p256["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"
    assert len(p256["evidence"]["occurrences"]) == 3
    assert (
        "curve"
        not in by_ref["crypto/algorithm/rsa/unknown"]["cryptoProperties"]["algorithmProperties"]
    )

    assert "ECDH P-256" in render_text(result)

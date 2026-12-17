"""Synthetic fixture: NIST P-256 under each of its names. Never executed.

A docstring that names prime256v1 or secp256r1 is not a finding.
"""

import ssl

import ecdsa
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from google.cloud import kms

key = ec.generate_private_key(ec.SECP256R1())  # expect: py.cryptography ec unknown P-256
curve = ec.SECP256R1()  # expect: py.cryptography ec unknown P-256
ssl.create_default_context().set_ecdh_curve("prime256v1")  # expect: py.ssl ecdh key-exchange P-256
signing_key = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)  # expect: py.libs ecdsa signature P-256
token = jwt.encode({"sub": "1"}, "k", algorithm="ES256")  # expect: jose.alg ecdsa signature P-256
KMS_ALG = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256  # expect: ec.curve ecdsa signature P-256

NAMES = (
    "secp256r1",  # expect: ec.curve ec unknown P-256
    "prime256v1",  # expect: ec.curve ec unknown P-256
    "nistp256",  # expect: ec.curve ec unknown P-256
    b"nistp256",  # expect: ec.curve ec unknown P-256
    "NIST P-256",  # expect: ec.curve ec unknown P-256
    "1.2.840.10045.3.1.7",  # expect: ec.curve ec unknown P-256
)
named_curve = "P-256"  # expect: ec.curve ec unknown P-256
SSH = ["ecdsa-sha2-nistp256", "ecdh-sha2-nistp256"]  # expect: ssh.algorithm ecdsa signature P-256; ssh.algorithm ecdh key-exchange P-256
CNG = ["ECDSA_P256", "ECDH_P256"]  # expect: ec.curve ecdsa signature P-256; ec.curve ecdh key-exchange P-256

# Lookalikes. prime256v1 in a comment is not a finding.
model = "P-256"
part = "XP-2560"
digest = "SHA-256"
help_text = "Use P-256 or prime256v1 for the default signing key"
key_file = "keys/ec_p256.pem"
chinese = "sm2p256v1"
hybrid = "SecP256r1MLKEM768"  # expect: pq.in-use hybrid-kem key-exchange

# Other curves keep their own name.
koblitz = ec.SECP256K1()  # expect: py.cryptography ec unknown secp256k1
wallet = jwt.encode({"sub": "1"}, "k", algorithm="ES256K")  # expect: jose.alg ecdsa signature secp256k1
aws_k1 = "ECC_SECG_P256K1"  # expect: ec.curve ec unknown secp256k1
brainpool = "brainpoolP256r1"  # expect: ec.curve ec unknown brainpoolP256r1

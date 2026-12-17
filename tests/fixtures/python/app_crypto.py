"""Synthetic fixture: pyca/cryptography usage. Never executed.

Mentions in a docstring, such as RS256 or ssh-rsa, are not findings.
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # expect: py.cryptography rsa unknown
ciphertext = key.public_key().encrypt(
    b"session key",
    padding.OAEP(  # expect: py.cryptography rsa key-exchange
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)
signature = key.sign(b"msg", padding.PKCS1v15(), hashes.SHA256())  # expect: py.cryptography rsa signature
pss = key.sign(b"msg", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())  # expect: py.cryptography rsa signature

ec_key = ec.generate_private_key(ec.SECP384R1())  # expect: py.cryptography ec unknown P-384
ec_sig = ec_key.sign(b"msg", ec.ECDSA(hashes.SHA256()))  # expect: py.cryptography ecdsa signature
shared = ec_key.exchange(ec.ECDH(), ec_key.public_key())  # expect: py.cryptography ecdh key-exchange

xkey = x25519.X25519PrivateKey.generate()  # expect: py.cryptography xdh key-exchange
edkey = ed25519.Ed25519PrivateKey.generate()  # expect: py.cryptography eddsa signature

loaded = serialization.load_pem_private_key(b"...", password=None)  # expect: py.cryptography unspecified unknown


def is_rsa(candidate: rsa.RSAPublicKey) -> bool:
    return isinstance(candidate, rsa.RSAPublicKey)  # expect: py.cryptography rsa unknown


legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # pqscan: ignore
# pqscan: ignore-next-line
also_legacy = rsa.generate_private_key(public_exponent=3, key_size=1024)

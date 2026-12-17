"""Synthetic fixture: other Python libraries. Never executed."""

import jwt
import paramiko
import rsa
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pkcs1_15
from Cryptodome.PublicKey import DSA
from jose.constants import ALGORITHMS
from nacl.public import Box
from paramiko.kex_curve25519 import KexCurve25519

pub, priv = rsa.newkeys(2048)  # expect: py.rsa rsa unknown
blob = rsa.encrypt(b"secret", pub)  # expect: py.rsa rsa key-exchange
proof = rsa.sign(b"msg", priv, "SHA-256")  # expect: py.rsa rsa signature

k = RSA.generate(2048)  # expect: py.pycryptodome rsa unknown
cipher = PKCS1_OAEP.new(k)  # expect: py.pycryptodome rsa key-exchange
signer = pkcs1_15.new(k)  # expect: py.pycryptodome rsa signature
e = ECC.generate(curve="P-256")  # expect: py.pycryptodome ec unknown P-256
d = DSA.generate(2048)  # expect: py.pycryptodome dsa signature

host_key = paramiko.RSAKey.generate(bits=3072)  # expect: py.paramiko rsa signature
kex = KexCurve25519  # expect: py.paramiko xdh key-exchange

token = jwt.encode({"sub": "1"}, "k", algorithm="RS256")  # expect: jose.alg rsa signature
claims = jwt.decode(token, "k", algorithms=["ES256", "HS256"])  # expect: jose.alg ecdsa signature P-256
default_alg = ALGORITHMS.PS256  # expect: jose.alg rsa signature

box = Box(None, None)  # expect: py.libs xdh key-exchange

jwk = {"kty": "EC", "crv": "P-256", "alg": "ES256", "x": "...", "y": "..."}  # expect: jose.jwk ecdsa signature P-256
okp = {"kty": "OKP", "crv": "X25519"}  # expect: jose.jwk xdh key-exchange

KEX_PREFERENCE = (
    "mlkem768x25519-sha256",  # expect: pq.in-use hybrid-kem key-exchange
    "curve25519-sha256",  # expect: ssh.algorithm xdh key-exchange
    "diffie-hellman-group14-sha256",  # expect: ssh.algorithm dh key-exchange
)
HOST_KEY_TYPES = ["ssh-ed25519", "rsa-sha2-512"]  # expect: ssh.algorithm eddsa signature; ssh.algorithm rsa signature

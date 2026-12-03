"""Synthetic fixture: lookalikes that must not produce findings.

The docstring mentions RS256, ECDH-ES, ssh-rsa and X25519MLKEM768.
"""

import hashlib

rsa = {"name": "local variable, not the rsa package"}
rsa_size = rsa["name"]


class Document:
    def sign(self, author: str) -> str:
        return hashlib.sha256(author.encode()).hexdigest()


message = "Configure the server to prefer RS256 or ES256 tokens and ssh-ed25519 host keys"
error = f"unsupported key type {rsa_size}"
curve_name = "Ed25519"  # a curve name on its own is not reported

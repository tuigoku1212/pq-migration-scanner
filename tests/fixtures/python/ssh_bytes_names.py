"""SSH algorithm names written as bytes, the way asyncssh registers them."""


def register_kex_alg(alg, *args):
    pass


register_kex_alg(b"mlkem768x25519-sha256", None)  # expect: pq.in-use hybrid-kem key-exchange
register_kex_alg(b"sntrup761x25519-sha512@openssh.com", None)  # expect: pq.in-use hybrid-kem key-exchange
register_kex_alg(b"curve25519-sha256", None)  # expect: ssh.algorithm xdh key-exchange
register_kex_alg(b"diffie-hellman-group14-sha256", None)  # expect: ssh.algorithm dh key-exchange
HOST_KEY_ALGS = [b"ssh-ed25519", b"rsa-sha2-512"]  # expect: ssh.algorithm eddsa signature; ssh.algorithm rsa signature
DER_PREFIX = b"\x30\x82\x01\x0a"
ASCII_BLOB = b"not an algorithm name"

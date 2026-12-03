"""Synthetic fixture: a public-key module imported but used in an unmodelled way."""

from cryptography.hazmat.primitives.asymmetric import dh  # expect: py.import dh key-exchange

helpers = vars(dh)

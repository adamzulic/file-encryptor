#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Core cryptographic functions for encryption and decryption."""

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.backends import default_backend
from os import urandom

PBKDF2_ITERATIONS = 600000
KEY_LENGTH_BYTES = 32
HASH_ALGORITHM = SHA256()
MIN_SECRET_LENGTH = 16


def derive_key(secret: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """Derives a key and salt from a secret using PBKDF2. Returns (key, salt)."""

    secret_length = len(secret)

    if secret_length < MIN_SECRET_LENGTH:
        raise ValueError("Secret must be at least 16 characters.")

    encoded_secret = secret.encode("utf-8")
    if salt is None:
        salt = urandom(16)
        kdf = PBKDF2HMAC(
            HASH_ALGORITHM,
            KEY_LENGTH_BYTES,
            salt,
            PBKDF2_ITERATIONS,
            backend=default_backend,
        )
        derived_key = kdf.derive(encoded_secret)
        return (derived_key, salt)
    else:
        kdf = PBKDF2HMAC(
            HASH_ALGORITHM,
            KEY_LENGTH_BYTES,
            salt,
            PBKDF2_ITERATIONS,
            backend=default_backend,
        )
        derived_key = kdf.derive(encoded_secret)
        return (derived_key, salt)

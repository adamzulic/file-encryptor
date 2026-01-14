#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Core cryptographic functions for encryption and decryption."""

# Imports
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from os import urandom

# Constant definitions
PBKDF2_ITERATIONS = 1000000
KEY_LENGTH_BYTES = 32
HASH_ALGORITHM = SHA256()
MIN_SECRET_LENGTH = 16
SALT_SIZE = 16
TAG_SIZE = 16
IV_SIZE = 12

# Functions
def derive_key(secret: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """
    Derives a key and salt from a secret using PBKDF2. Returns (key, salt).
    
    :param secret: The text based secret from which to derive the key.
    :type secret: str
    :param salt: Description
    :type salt: bytes
    :return: A tuple of the derived key bytes and salt bytes.
    :rtype: tuple[bytes, bytes]
    """

    secret_length = len(secret)

    if secret_length < MIN_SECRET_LENGTH:
        raise ValueError("Secret must be at least 16 characters.")

    encoded_secret = secret.encode("utf-8")

    if salt is None:
        salt = urandom(SALT_SIZE)
        kdf = PBKDF2HMAC(
            HASH_ALGORITHM,
            KEY_LENGTH_BYTES,
            salt,
            PBKDF2_ITERATIONS,
            backend=default_backend()
        )
        derived_key = kdf.derive(encoded_secret)
        return (derived_key, salt)
    
    kdf = PBKDF2HMAC(
        HASH_ALGORITHM,
        KEY_LENGTH_BYTES,
        salt,
        PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    derived_key = kdf.derive(encoded_secret)
    return (derived_key, salt)
    
def encrypt_data(plaintext: bytes, secret: str) -> bytes:
    """
    Encrypts data using the AES algorithm under GCM mode using plaintext and a secret.
    
    :param plaintext: Description
    :type plaintext: bytes
    :param secret: Description
    :type secret: str
    :return: Description
    :rtype: bytes
    """

    key, salt = derive_key(secret)
    iv = urandom(IV_SIZE)

    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag

    return salt + iv + ciphertext + tag

def decrypt_data(ciphertext: bytes, secret: str) -> bytes:
    pass

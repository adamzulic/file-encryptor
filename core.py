#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Core cryptographic functions for derivation, encryption and decryption."""

# Imports
from os import urandom
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import logging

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

    if len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(f"Secret must be at least {MIN_SECRET_LENGTH} characters.")

    encoded_secret = secret.encode("utf-8")

    if salt is None:
        salt = urandom(SALT_SIZE)
        kdf = PBKDF2HMAC(
            HASH_ALGORITHM,
            KEY_LENGTH_BYTES,
            salt,
            PBKDF2_ITERATIONS,
            backend=default_backend(),
        )
        derived_key = kdf.derive(encoded_secret)
        return (derived_key, salt)

    kdf = PBKDF2HMAC(
        HASH_ALGORITHM,
        KEY_LENGTH_BYTES,
        salt,
        PBKDF2_ITERATIONS,
        backend=default_backend(),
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
    """
    Decrypts data using the AES algorithm under GCM mode using ciphertext and a secret.

    :param ciphertext: The bundled encrypted data including the salt, IV, ciphertext and tag.
    :type ciphertext: bytes
    :param secret: The text secret used for derivation.
    :type secret: str
    :return: The original decrypted plaintext bytes.
    :rtype: bytes
    """
    
    try:
        if len(ciphertext) < SALT_SIZE + IV_SIZE + TAG_SIZE:
            raise ValueError("Encrypted data too short or corrupted.")

        # Slicing the ciphertext into the salt, iv, encrypted data and auth tag.
        salt = ciphertext[:SALT_SIZE]
        iv = ciphertext[SALT_SIZE : SALT_SIZE + IV_SIZE]
        encrypted_data = ciphertext[SALT_SIZE + IV_SIZE : -TAG_SIZE]
        tag = ciphertext[-TAG_SIZE:]

        # Derive key from the secret and the sliced salt, discard the returned salt as it is identical.
        key, _ = derive_key(secret, salt)

        # Create the cipher instance
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
        decryptor = cipher.decryptor()

        # Mismatched secret will fail in tag verification below.
        plaintext = decryptor.update(encrypted_data) + decryptor.finalize_with_tag(tag)

        return plaintext
    
    except:
        logging.warning("...")
        raise ValueError("Tampered data or incorrect secret. See log for details.")
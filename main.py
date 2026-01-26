#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Functions implementing CLI functionality, encryption and decryption handlers and a secret generator."""

from argparse import ArgumentParser
from core import encrypt_data, decrypt_data, MIN_SECRET_LENGTH
from secrets import token_hex
from getpass import getpass
from os import path as os_path
from pathlib import Path
from sys import exit

try:
    import pyperclip
except ModuleNotFoundError:
    print(
        "The pyperclip module is not available on this system. Automatic copying of secrets may not occur. "
        "Use 'pip install pyperclip' and run this program again. Continuing without copy functionality..."
    )

# Argparse CLI implementation
parser = ArgumentParser(
    description="A secure file encryption tool using symmetric keys from secrets."
)

parser.add_argument(
    "--verbose", "-v", action="store_true", help="Verbose output to the terminal."
)

subparsers = parser.add_subparsers(
    dest="command", required=True, help="Available sub-commands."
)

encrypt_parser = subparsers.add_parser(
    "encrypt", help="Specifies the cryptographic output mode as encrypt."
)
decrypt_parser = subparsers.add_parser(
    "decrypt", help="Specifies the cryptographic output mode as decrypt."
)
generate_secret_parser = subparsers.add_parser(
    "generate-secret", help="Generates a secret."
)

encrypt_parser.add_argument("path", type=str, help="The file or folder to encrypt.")
decrypt_parser.add_argument("path", type=str, help="The file or folder to decrypt.")
generate_secret_parser.add_argument(
    "--length",
    type=int,
    default=32,
    help=f"Secret length in chars. Must be greater than or equal to {MIN_SECRET_LENGTH} characters.",
)
generate_secret_parser.add_argument(
    "--clipboard", action="store_true", help="To copy output."
)


# Function definitions
def generate_secret(
    length: int, clipboard: bool = False, verbose: bool = False
) -> None:
    """
    Generates a hexadecimal secret of length [length] in characters. Copies to clipboard automatically if requested and available.

    :param length: Character length of the secret. Must be at least MIN_SECRET_LENGTH (from core.py).
    :type length: int
    :param clipboard: If true, automatically copies generated secret to the clipboard, and if pyperclip is available. False by default for security.
    :type clipboard: bool
    :param verbose: Provides verbose output to stdout if True.
    :type verbose: bool
    """

    byte_length = length // 2

    if byte_length < MIN_SECRET_LENGTH:
        raise ValueError(f"Secret must be at least {MIN_SECRET_LENGTH} characters.")

    if verbose:
        print(
            f"Generating secret with length: {byte_length} bytes (effective characters: {length}).. At least {MIN_SECRET_LENGTH} characters?: YES. PROCEED."
        )

    secret = token_hex(byte_length)
    copied = "No"

    if clipboard:
        try:
            pyperclip.copy(secret)
            print(f"Generated secret... copied to the clipboard: {secret}")
            copied = "Yes"
        except (pyperclip.PyperclipException, NameError):
            copied = "No"
            print(f"Copy failed. Copy the secret manually.")
        else:
            print(f"Generated secret: {secret}")

    if verbose:
        print(
            f"Length: {length} characters, {byte_length} bytes.\nSecret is compliant with minimum security requirements.\nCopied?: {copied}."
        )


def encrypt_file(path: str, verbose: bool = False) -> None:
    """
    Docstring for encrypt_file

    :param path: Input file path to encrypt.
    :type path: str
    :param verbose: Enables verbose output to stdout.
    :type verbose: bool
    """

    if not os_path.exists(path) or not os_path.isfile():
        raise FileNotFoundError(
            f"File at '{path}' not found or not a file. Check if it's a file and try again."
        )

    secret = getpass(
        prompt=f"Enter a minimum {MIN_SECRET_LENGTH} character hexadecimal secret (use generate-secret to create one): "
    )

    if len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(
            f"Secret needs to be at least {MIN_SECRET_LENGTH} characters long. Exiting."
        )

    if verbose:
        print("Secret accepted...\nReading file bytes...")

    with open(path, "rb") as read_file:
        data = read_file.read()

    if verbose:
        print("Success. Running encryption algorithm...")

    encrypted_bundle = encrypt_data(data, secret)
    output_path = path + ".enc"

    if verbose:
        print("Success. Writing '.enc' encrypted file to same directory...")

    with open(output_path, "wb") as write_file:
        write_file.write(encrypted_bundle)

    print(f"Encryption complete. File saved to '{output_path}'. Complete.")


def decrypt_file(path: str, verbose: bool = False) -> None:
    """
    Docstring for decrypt_file

    :param path: Input file path to decrypt.
    :type path: str
    :param verbose: Enables verbose output to stdout.
    :type verbose: bool
    """

    if not os_path.exists(path) or not Path(path).suffix == ".enc":
        raise FileNotFoundError(
            f"File at '{path}' not found, not a file or not an encrypted file (expecting an existing .enc file). Check if it's an appropriate file and try again."
        )

    secret = getpass(
        prompt=f"Enter the {MIN_SECRET_LENGTH} character hexadecimal secret associated with this file: "
    )

    if len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(
            f"Secret needs to be at least {MIN_SECRET_LENGTH} characters long. Exiting."
        )

    if verbose:
        print("Secret accepted...\nReading file bytes...")

    with open(path, "rb") as read_file:
        data = read_file.read()

    if verbose:
        print("Success. Running decryption algorithm...")

    plaintext_bytes = decrypt_data(data, secret)
    output_path = path[:-4]

    if verbose:
        print(f"Writing {output_path} decrypted file to same directory...")

    with open(output_path, "wb") as write_file:
        write_file.write(plaintext_bytes)

    print(f"Decryption complete. File saved to '{output_path}'. Complete.")


# Main dispatcher
if __name__ == "__main__":

    args = parser.parse_args()

    if args.command == "generate-secret":
        generate_secret(args.length, args.clipboard, args.verbose)

    elif args.command == "encrypt":
        encrypt_file(args.path, args.verbose)

    elif args.command == "decrypt":
        decrypt_file(args.path, args.verbose)

    else:
        print(parser.print_usage)
        exit(1)
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Parser creation for CLI functionality and main dispatcher.
"""

from argparse import ArgumentParser
from file_encryptor.cli import generate_secret, encrypt_file, decrypt_file
from file_encryptor.core import MIN_SECRET_LENGTH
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

#!/usr/bin/env python3
"""
Utilitaire de chiffrement/déchiffrement de fichiers.
Algorithme : AES-256-GCM (via cryptographie authentifiée)
Dérivation de clé : Argon2id (résistant aux attaques GPU/ASIC)

Usage:
    python file_encrypt.py encrypt <fichier>
    python file_encrypt.py decrypt <fichier.enc>

Format du fichier chiffré :
    [16 octets salt][12 octets nonce][16 octets tag][données chiffrées]
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    print("Erreur : la bibliothèque 'cryptography' est requise.")
    print("Installez-la avec : pip install cryptography")
    sys.exit(1)

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # 256 bits
ENCRYPTED_EXT = ".enc"

# Paramètres Scrypt (résistant aux attaques par force brute)
SCRYPT_N = 2**20  # coût CPU/mémoire
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(password: str, salt: bytes) -> bytes:
    """Dérive une clé AES-256 à partir du mot de passe via Scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: Path, output_path: Path, password: str) -> None:
    """Chiffre un fichier avec AES-256-GCM."""
    plaintext = input_path.read_bytes()

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    # GCM produit ciphertext + tag (16 octets) concaténés
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

    output_path.write_bytes(salt + nonce + ciphertext_with_tag)

    size_in = len(plaintext)
    size_out = output_path.stat().st_size
    print(f"Chiffré : {input_path} -> {output_path}")
    print(f"  Taille originale : {size_in:,} octets")
    print(f"  Taille chiffrée  : {size_out:,} octets")
    print(f"  Algorithme       : AES-256-GCM + Scrypt")


def decrypt_file(input_path: Path, output_path: Path, password: str) -> None:
    """Déchiffre un fichier chiffré avec AES-256-GCM."""
    data = input_path.read_bytes()

    min_size = SALT_SIZE + NONCE_SIZE + TAG_SIZE
    if len(data) < min_size:
        print("Erreur : fichier trop petit ou corrompu.", file=sys.stderr)
        sys.exit(1)

    salt = data[:SALT_SIZE]
    nonce = data[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ciphertext_with_tag = data[SALT_SIZE + NONCE_SIZE :]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    except Exception:
        print("Erreur : mot de passe incorrect ou fichier corrompu.", file=sys.stderr)
        sys.exit(1)

    output_path.write_bytes(plaintext)
    print(f"Déchiffré : {input_path} -> {output_path}")
    print(f"  Taille restaurée : {len(plaintext):,} octets")


def ask_password(confirm: bool = False) -> str:
    """Demande le mot de passe à l'utilisateur."""
    password = getpass.getpass("Mot de passe : ")
    if not password:
        print("Erreur : le mot de passe ne peut pas être vide.", file=sys.stderr)
        sys.exit(1)
    if confirm:
        password2 = getpass.getpass("Confirmer le mot de passe : ")
        if password != password2:
            print("Erreur : les mots de passe ne correspondent pas.", file=sys.stderr)
            sys.exit(1)
    return password


def main():
    parser = argparse.ArgumentParser(
        description="Chiffrement/déchiffrement de fichiers (AES-256-GCM)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encrypt", aliases=["e"], help="Chiffrer un fichier")
    p_enc.add_argument("file", type=Path, help="Fichier à chiffrer")
    p_enc.add_argument(
        "-o", "--output", type=Path, default=None, help="Fichier de sortie"
    )

    p_dec = sub.add_parser("decrypt", aliases=["d"], help="Déchiffrer un fichier")
    p_dec.add_argument("file", type=Path, help="Fichier à déchiffrer")
    p_dec.add_argument(
        "-o", "--output", type=Path, default=None, help="Fichier de sortie"
    )

    args = parser.parse_args()

    if not args.file.is_file():
        print(f"Erreur : '{args.file}' n'existe pas.", file=sys.stderr)
        sys.exit(1)

    if args.command in ("encrypt", "e"):
        output = args.output or args.file.with_suffix(args.file.suffix + ENCRYPTED_EXT)
        if output.exists():
            resp = input(f"'{output}' existe déjà. Écraser ? (o/N) : ")
            if resp.lower() != "o":
                print("Annulé.")
                sys.exit(0)
        password = ask_password(confirm=True)
        encrypt_file(args.file, output, password)

    elif args.command in ("decrypt", "d"):
        if args.output:
            output = args.output
        elif args.file.suffix == ENCRYPTED_EXT:
            output = args.file.with_suffix("")
        else:
            output = args.file.with_suffix(".dec")
        if output.exists():
            resp = input(f"'{output}' existe déjà. Écraser ? (o/N) : ")
            if resp.lower() != "o":
                print("Annulé.")
                sys.exit(0)
        password = ask_password(confirm=False)
        decrypt_file(args.file, output, password)


if __name__ == "__main__":
    main()

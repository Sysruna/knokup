"""Ephemeral AES-256-GCM encryption, timing-safe comparison, and zero-fill wiping for knokup."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12


def generate_ephemeral_key() -> bytearray:
    return bytearray(secrets.token_bytes(32))


def zero_wipe(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def timing_safe_equal(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def encrypt_ephemeral(key: bytearray | bytes, plaintext: str, aad: bytes) -> Tuple[bytearray, bytearray]:
    nonce = bytearray(os.urandom(NONCE_SIZE))
    ct = bytearray(AESGCM(bytes(key)).encrypt(bytes(nonce), plaintext.encode("utf-8"), aad))
    return nonce, ct


def decrypt_ephemeral(key: bytearray | bytes, nonce: bytearray | bytes, ct: bytearray | bytes, aad: bytes) -> str:
    return AESGCM(bytes(key)).decrypt(bytes(nonce), bytes(ct), aad).decode("utf-8")


def write_private_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

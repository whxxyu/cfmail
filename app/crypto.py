"""AES-256-GCM encryption at rest helpers for CFMail."""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PREFIX = "enc:v1:"


def encrypt_value(key: bytes, plaintext: str | None) -> str | None:
    """Encrypt a string with AES-256-GCM. Returns None if plaintext is None."""
    if plaintext is None:
        return None
    if not key or plaintext == "":
        return plaintext
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"{_PREFIX}{token}"


def decrypt_value(key: bytes, stored: str | None) -> str | None:
    """Decrypt an AES-256-GCM string, passing through legacy unencrypted values."""
    if stored is None or stored == "":
        return stored
    if not stored.startswith(_PREFIX):
        return stored
    if not key:
        raise RuntimeError("Missing CFMAIL_ENCRYPTION_KEY for encrypted record")
    raw = base64.urlsafe_b64decode(stored[len(_PREFIX):])
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")

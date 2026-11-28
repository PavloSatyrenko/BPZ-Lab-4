"""Симетричне автентифіковане шифрування AES-128-GCM (ЛР4, варіант 18)."""
from __future__ import annotations

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
KEY_SIZE = 16  # 128 біт для AES-128-GCM


def encrypt(plaintext: bytes, key: bytes, associated: bytes = b"") -> bytes:
    """БЕЗПЕЧНО: шифрує plaintext за схемою AES-128-GCM з унікальним 96-бітовим nonce."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-128-GCM вимагає ключ завдовжки {KEY_SIZE} байтів, отримано {len(key)}")
    nonce = os.urandom(NONCE_SIZE)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, associated)
    return nonce + ct_and_tag


def decrypt(blob: bytes, key: bytes, associated: bytes = b"") -> bytes:
    """Перевіряє тег автентичності AES-128-GCM і повертає відкритий текст або піднімає InvalidTag."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-128-GCM вимагає ключ завдовжки {KEY_SIZE} байтів, отримано {len(key)}")
    if len(blob) < NONCE_SIZE + 16:
        raise ValueError("Некоректний шифротекст: замала довжина")
    nonce, ct_and_tag = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ct_and_tag, associated)

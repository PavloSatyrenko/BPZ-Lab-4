"""Модульні тести для ЛР4, варіант 18 (AES-128-GCM, Ed25519, RSA 24-біт, типові помилки)."""
from __future__ import annotations

import os
import sys
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crypto_lab.aead import decrypt, encrypt
from crypto_lab.misuse_demo import demo_static_iv_cbc, demo_unsalted_password_hash
from crypto_lab.rsa_edu import decrypt as rsa_dec, encrypt as rsa_enc, is_probable_prime, keygen
from crypto_lab.sign_demo import sign_and_verify_demo

# ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
TEST_KEY_128 = b"0" * 16


def test_aead_aes128_gcm_roundtrip_and_tamper():
    blob1 = encrypt(b"secret payload", TEST_KEY_128, associated=b"hdr")
    blob2 = encrypt(b"secret payload", TEST_KEY_128, associated=b"hdr")
    assert blob1 != blob2  # унікальний nonce
    assert decrypt(blob1, TEST_KEY_128, associated=b"hdr") == b"secret payload"

    # Зміна 1 біта шифротексту
    tampered_ct = blob1[:-1] + bytes([blob1[-1] ^ 1])
    with pytest.raises(InvalidTag):
        decrypt(tampered_ct, TEST_KEY_128, associated=b"hdr")

    # Зміна 1 біта асоційованих даних
    with pytest.raises(InvalidTag):
        decrypt(blob1, TEST_KEY_128, associated=b"hdr2")


def test_aead_rejects_wrong_key_length():
    with pytest.raises(ValueError):
        encrypt(b"data", b"short")


def test_rsa_24bit_variant18():
    k = keygen(bits=24)
    assert is_probable_prime(k["p"]) and k["p"].bit_length() == 24
    assert is_probable_prime(k["q"]) and k["q"].bit_length() == 24
    assert (k["e"] * k["d"]) % k["phi"] == 1
    m = 42
    c = rsa_enc(m, k["e"], k["n"])
    assert rsa_dec(c, k["d"], k["n"]) == m


def test_ed25519_signature():
    res = sign_and_verify_demo(b"test message")
    assert res["sig_len"] == 64
    assert res["valid_ok"] is True
    assert res["tampered_msg_rejected"] is True
    assert res["tampered_sig_rejected"] is True


def test_misuse_demonstrations():
    res_iv = demo_static_iv_cbc(TEST_KEY_128, b"identical message")
    assert res_iv["static_equal"] is True
    assert res_iv["random_equal"] is False

    res_pwd = demo_unsalted_password_hash("TestPass-2026!")
    assert res_pwd["unsalted_equal"] is True
    assert res_pwd["salted_equal"] is False

"""Демонстрація типових помилок застосування криптографії (ЛР4, варіант 18):
1) статичний вектор ініціалізації в CBC;
2) хешування пароля без солі.
"""
from __future__ import annotations

import hashlib
import os
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def demo_static_iv_cbc(key: bytes, msg: bytes) -> dict:
    """Порівняння статичного IV (вразливо) і випадкового IV (безпечно) у режимі AES-128-CBC."""
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(msg) + padder.finalize()

    # ВРАЗЛИВО: фіксований статичний IV детермінізує шифрування
    static_iv = b"\x00" * 16
    c1 = Cipher(algorithms.AES(key), modes.CBC(static_iv)).encryptor()
    ct_static_1 = c1.update(padded) + c1.finalize()
    c2 = Cipher(algorithms.AES(key), modes.CBC(static_iv)).encryptor()
    ct_static_2 = c2.update(padded) + c2.finalize()

    # БЕЗПЕЧНО: унікальний випадковий IV для кожного повідомлення
    iv1 = os.urandom(16)
    iv2 = os.urandom(16)
    s1 = Cipher(algorithms.AES(key), modes.CBC(iv1)).encryptor()
    ct_rand_1 = iv1 + s1.update(padded) + s1.finalize()
    s2 = Cipher(algorithms.AES(key), modes.CBC(iv2)).encryptor()
    ct_rand_2 = iv2 + s2.update(padded) + s2.finalize()

    return {
        "static_equal": ct_static_1 == ct_static_2,
        "ct_static_1": ct_static_1.hex()[:48],
        "ct_static_2": ct_static_2.hex()[:48],
        "random_equal": ct_rand_1 == ct_rand_2,
        "ct_rand_1": ct_rand_1.hex()[:48],
        "ct_rand_2": ct_rand_2.hex()[:48],
    }


def demo_unsalted_password_hash(password: str) -> dict:
    """Порівняння хешування пароля без солі (вразливо) та із сіллю й KDF (безпечно)."""
    # ВРАЗЛИВО: швидкий SHA-256 без солі — однакові паролі мають однаковий хеш
    h_unsalted_1 = hashlib.sha256(password.encode("utf-8")).hexdigest()
    h_unsalted_2 = hashlib.sha256(password.encode("utf-8")).hexdigest()

    # БЕЗПЕЧНО: унікальна сіль 16 байтів + повільний PBKDF2-HMAC-SHA256
    salt1 = os.urandom(16)
    salt2 = os.urandom(16)
    h_salted_1 = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt1, 200_000).hex()
    h_salted_2 = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt2, 200_000).hex()

    return {
        "unsalted_equal": h_unsalted_1 == h_unsalted_2,
        "h_unsalted_1": h_unsalted_1[:32],
        "h_unsalted_2": h_unsalted_2[:32],
        "salted_equal": h_salted_1 == h_salted_2,
        "h_salted_1": h_salted_1[:32],
        "h_salted_2": h_salted_2[:32],
    }


if __name__ == "__main__":
    # ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
    test_key = b"0123456789abcdef"
    res_iv = demo_static_iv_cbc(test_key, b"Transfer 1000 UAH to account 42")
    print("1) Статичний IV у CBC:")
    print(f"   # ВРАЗЛИВО: однаковий шифротекст? {res_iv['static_equal']} ({res_iv['ct_static_1']}...)")
    print(f"   # БЕЗПЕЧНО: випадковий IV -> однакові? {res_iv['random_equal']} ({res_iv['ct_rand_1']}... vs {res_iv['ct_rand_2']}...)")

    res_pwd = demo_unsalted_password_hash("TestPass-2026!")
    print("2) Хешування пароля без солі:")
    print(f"   # ВРАЗЛИВО: однакові хеші? {res_pwd['unsalted_equal']} ({res_pwd['h_unsalted_1']}...)")
    print(f"   # БЕЗПЕЧНО: з сіллю -> однакові? {res_pwd['salted_equal']} ({res_pwd['h_salted_1']}... vs {res_pwd['h_salted_2']}...)")

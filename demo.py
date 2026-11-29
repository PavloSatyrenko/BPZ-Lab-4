from __future__ import annotations

import math
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "repo_course", "labs", "code", "lab04_crypto")))

from crypto_lab.aead import decrypt as aead_decrypt, encrypt as aead_encrypt
from crypto_lab.misuse_demo import demo_static_iv_cbc, demo_unsalted_password_hash
from crypto_lab.rsa_edu import decrypt, egcd, encrypt, fast_pow_mod, is_probable_prime, keygen, modinv
from crypto_lab.sign_demo import sign_and_verify_demo


def factorize_trial(n: int) -> tuple[int, int]:
    if n % 2 == 0:
        return 2, n // 2
    limit = math.isqrt(n)
    d = 3
    while d <= limit:
        if n % d == 0:
            return d, n // d
        d += 2
    return 1, n


def main() -> None:
    val, _ = fast_pow_mod(7, 13, 100)
    c_ctrl = encrypt(65, 17, 3233)
    print(f"RSA check: 7^13 mod 100={val}, prime(7919)={is_probable_prime(7919)}, modinv={modinv(17, 3120)}")
    print(f"RSA test (61,53): 65 -> {c_ctrl} -> {decrypt(c_ctrl, 2753, 3233)}")

    k = keygen(bits=24)
    c24 = encrypt(42, k["e"], k["n"])
    print(f"RSA-24: n={k['n']}, 42 -> {c24} -> {decrypt(c24, k['d'], k['n'])}")

    for bits in (16, 20, 24, 28):
        t0 = time.perf_counter()
        kb = keygen(bits=bits)
        dt_gen = (time.perf_counter() - t0) * 1000.0
        t0 = time.perf_counter()
        fp, fq = factorize_trial(kb["n"])
        dt_fac = (time.perf_counter() - t0) * 1000.0
        print(f"  bits={bits}: gen={dt_gen:.2f}ms, factor={dt_fac:.2f}ms ({fp}*{fq})")

    key = b"0" * 16
    blob = aead_encrypt(b"secret payload", key, associated=b"hdr")
    print(f"AEAD: len={len(blob)}, pt={aead_decrypt(blob, key, associated=b'hdr')}")

    r_iv = demo_static_iv_cbc(key, b"Transfer 1000 UAH to account 42")
    r_pw = demo_unsalted_password_hash("TestPass-2026!")
    print(f"CBC static_eq={r_iv['static_equal']}, rand_eq={r_iv['random_equal']}")
    print(f"Hash unsalted_eq={r_pw['unsalted_equal']}, salted_eq={r_pw['salted_equal']}")

    sres = sign_and_verify_demo(b"lab4 demo message")
    print(f"Ed25519: len={sres['sig_len']}, ok={sres['valid_ok']}, msg_rej={sres['tampered_msg_rejected']}, sig_rej={sres['tampered_sig_rejected']}")


if __name__ == "__main__":
    main()

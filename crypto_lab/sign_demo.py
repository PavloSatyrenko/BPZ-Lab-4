"""Формування та перевірка електронного підпису Ed25519 (ЛР4, варіант 18)."""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sign_and_verify_demo(msg: bytes = b"lab4 demo message") -> dict:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    sig = priv.sign(msg)

    # Перевірка коректного повідомлення
    pub.verify(sig, msg)

    # Перевірка підміненого повідомлення
    tampered_msg_rejected = False
    try:
        pub.verify(sig, msg + b"x")
    except InvalidSignature:
        tampered_msg_rejected = True

    # Перевірка підміненого підпису
    bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])
    tampered_sig_rejected = False
    try:
        pub.verify(bad_sig, msg)
    except InvalidSignature:
        tampered_sig_rejected = True

    return {
        "sig_len": len(sig),
        "sig_hex": sig.hex(),
        "valid_ok": True,
        "tampered_msg_rejected": tampered_msg_rejected,
        "tampered_sig_rejected": tampered_sig_rejected,
    }


if __name__ == "__main__":
    res = sign_and_verify_demo()
    print(f"Ed25519 підпис ({res['sig_len']} байтів): {res['sig_hex'][:48]}...")
    print(f"Коректний підпис перевірено: {res['valid_ok']}")
    print(f"Підміна повідомлення відхилена (InvalidSignature): {res['tampered_msg_rejected']}")
    print(f"Підміна підпису відхилена (InvalidSignature): {res['tampered_sig_rejected']}")

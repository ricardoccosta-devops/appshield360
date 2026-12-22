from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from app.core.config import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH

# OWASP Password Storage Cheat Sheet: scrypt with N=2^15, r=8, p=3.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 3
KEY_LENGTH = 32


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=128 * n * r * 2, dklen=KEY_LENGTH
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _derive(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    encoded_salt = base64.b64encode(salt).decode("ascii")
    encoded_digest = base64.b64encode(digest).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${encoded_salt}${encoded_digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, encoded_salt, encoded_digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(encoded_digest)
        actual = _derive(password, base64.b64decode(encoded_salt), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def validate_password_policy(password: str, username: str) -> None:
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must have between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters")
    if username.lower() in password.lower():
        raise ValueError("Password must not contain the username")
    if len(set(password)) < 5:
        raise ValueError("Password is too repetitive")

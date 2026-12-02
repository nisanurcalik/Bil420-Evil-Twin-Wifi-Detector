"""Parola hash (bcrypt) ve JWT yardımcıları (README §5.1).

- bcrypt cost >= 12
- JWT: HS256, kısa ömürlü (exp/iat), alg sabit ('none' ve diğerleri reddedilir)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

BCRYPT_ROUNDS = 12
ALLOWED_ALG = "HS256"
# bcrypt yalnızca ilk 72 byte'ı kullanır; daha uzun parolalar sessizce kesilmesin.
MAX_PASSWORD_BYTES = 72

# Kullanıcı bulunamadığında da bcrypt çalıştırmak için (zamanlama ile
# kullanıcı adı keşfini zorlaştırır).
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(BCRYPT_ROUNDS)).decode()


class TokenError(Exception):
    """Geçersiz / süresi dolmuş token."""


def hash_password(password: str, rounds: int = BCRYPT_ROUNDS) -> str:
    """bcrypt ile parola hash'ler (cost >= 12)."""
    if rounds < BCRYPT_ROUNDS:
        raise ValueError("bcrypt cost en az 12 olmalı")
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError("parola 72 byte'tan uzun olamaz")
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds)).decode("ascii")


def verify_password(password: str, password_hash: str | None) -> bool:
    """Sabit-zamanlı karşılaştırma; hash None ise dummy hash ile zaman harcar."""
    raw = password.encode("utf-8")[:MAX_PASSWORD_BYTES]
    target = (password_hash or _DUMMY_HASH).encode("ascii")
    try:
        ok = bcrypt.checkpw(raw, target)
    except ValueError:
        return False
    return ok and password_hash is not None


def _check_alg(alg: str) -> None:
    if alg != ALLOWED_ALG:
        raise ValueError(f"Yalnızca {ALLOWED_ALG} desteklenir (verilen: {alg!r})")


def create_token(username: str, secret: str, alg: str = ALLOWED_ALG, ttl_min: int = 60,
                 user_id: int | None = None) -> str:
    """exp/iat'li JWT üretir."""
    _check_alg(alg)
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_min)).timestamp()),
    }
    if user_id is not None:
        payload["uid"] = user_id
    return jwt.encode(payload, secret, algorithm=alg)


def decode_token(token: str, secret: str, alg: str = ALLOWED_ALG) -> dict:
    """JWT doğrular: alg sabit (HS256), exp/iat/sub zorunlu. Hata → TokenError."""
    _check_alg(alg)
    try:
        return jwt.decode(
            token,
            secret,
            algorithms=[alg],
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc

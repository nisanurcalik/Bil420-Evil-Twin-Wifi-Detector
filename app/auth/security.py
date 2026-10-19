"""Parola hash (bcrypt) ve JWT yardımcıları (README §5.1) — Faz 4.

- bcrypt cost >= 12
- JWT: HS256, kısa ömürlü (exp/iat), alg sabit ('none' reddedilir)
"""

from __future__ import annotations


def hash_password(password: str) -> str:
    """bcrypt ile parola hash'ler (cost >= 12). Faz 4."""
    raise NotImplementedError("hash_password Faz 4'te implemente edilecek")


def verify_password(password: str, password_hash: str) -> bool:
    raise NotImplementedError("verify_password Faz 4'te implemente edilecek")


def create_token(username: str, secret: str, alg: str, ttl_min: int) -> str:
    """exp/iat'li JWT üretir. Faz 4."""
    raise NotImplementedError("create_token Faz 4'te implemente edilecek")


def decode_token(token: str, secret: str, alg: str) -> dict:
    """JWT doğrular (alg sabit, 'none' reddedilir). Faz 4."""
    raise NotImplementedError("decode_token Faz 4'te implemente edilecek")

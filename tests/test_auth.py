"""Auth testleri: bcrypt, JWT, rate limit (README §5.1) — Faz 4."""

import pytest

pytestmark = pytest.mark.skip(reason="auth Faz 4'te implemente edilecek")


def test_password_hash_roundtrip():
    ...  # TODO(Faz 4): hash_password / verify_password


def test_jwt_rejects_alg_none():
    ...  # TODO(Faz 4): alg='none' token reddedilmeli

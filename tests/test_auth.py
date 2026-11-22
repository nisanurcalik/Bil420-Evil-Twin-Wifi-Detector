"""Auth testleri: bcrypt, JWT, rate limit (README §5.1)."""

import base64
import json
import time

import jwt
import pytest

from app.auth.rate_limit import RateLimiter
from app.auth.security import (
    TokenError,
    create_token,
    decode_token,
    hash_password,
    verify_password,
)

SECRET = "test-secret-0123456789"


def test_password_hash_roundtrip():
    h = hash_password("correct horse battery")
    assert h.startswith("$2b$12$")  # bcrypt, cost 12
    assert verify_password("correct horse battery", h)
    assert not verify_password("wrong password!!", h)


def test_verify_password_without_user_is_false():
    assert verify_password("anything", None) is False


def test_hash_rejects_low_cost():
    with pytest.raises(ValueError):
        hash_password("x" * 12, rounds=4)


def test_jwt_roundtrip():
    tok = create_token("alice", SECRET, "HS256", 30, user_id=7)
    claims = decode_token(tok, SECRET, "HS256")
    assert claims["sub"] == "alice" and claims["uid"] == 7
    assert claims["exp"] - claims["iat"] == 30 * 60


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_jwt_rejects_alg_none():
    now = int(time.time())
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': 'alice', 'uid': 1, 'iat': now, 'exp': now + 600})}."
    with pytest.raises(TokenError):
        decode_token(forged, SECRET, "HS256")


def test_jwt_rejects_other_alg_and_wrong_secret():
    now = int(time.time())
    payload = {"sub": "a", "uid": 1, "iat": now, "exp": now + 600}
    with pytest.raises(TokenError):
        decode_token(jwt.encode(payload, SECRET, algorithm="HS512"), SECRET, "HS256")
    with pytest.raises(TokenError):
        decode_token(jwt.encode(payload, "other-secret-xxxxxxxx", algorithm="HS256"), SECRET, "HS256")
    with pytest.raises(ValueError):
        create_token("a", SECRET, "none")


def test_jwt_rejects_expired_and_missing_exp():
    now = int(time.time())
    expired = jwt.encode({"sub": "a", "iat": now - 3600, "exp": now - 60}, SECRET, algorithm="HS256")
    with pytest.raises(TokenError):
        decode_token(expired, SECRET, "HS256")
    no_exp = jwt.encode({"sub": "a", "iat": now}, SECRET, algorithm="HS256")
    with pytest.raises(TokenError):
        decode_token(no_exp, SECRET, "HS256")


def test_rate_limiter_window():
    rl = RateLimiter(max_attempts=5, window_sec=300)
    for i in range(5):
        assert rl.check("ip|bob", now=100 + i)
        rl.hit("ip|bob", now=100 + i)
    assert not rl.check("ip|bob", now=110)
    assert rl.check("ip|alice", now=110)          # anahtar başına ayrı
    assert rl.retry_after("ip|bob", now=110) > 0
    assert rl.check("ip|bob", now=401)            # pencere kaydı
    rl.reset("ip|bob")
    assert rl.check("ip|bob", now=110)

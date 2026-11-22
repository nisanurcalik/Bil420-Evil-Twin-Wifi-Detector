"""Auth: bcrypt parola, JWT, rate limiting (README §5.1).

`get_current_user` korumalı tüm REST endpoint'lerinin kullandığı dependency'dir
(`Authorization: Bearer <jwt>`).
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.security import TokenError, decode_token
from app.config import get_settings

_bearer = HTTPBearer(auto_error=False)


@dataclass(slots=True, frozen=True)
class CurrentUser:
    id: int
    username: str
    exp: int


def user_from_token(token: str) -> CurrentUser:
    settings = get_settings()
    claims = decode_token(token, settings.jwt_secret, settings.jwt_alg)
    uid = claims.get("uid")
    if not isinstance(uid, int):
        raise TokenError("uid claim eksik")
    return CurrentUser(id=uid, username=str(claims["sub"]), exp=int(claims["exp"]))


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> CurrentUser:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kimlik doğrulama gerekli",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return user_from_token(creds.credentials)
    except TokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Geçersiz veya süresi dolmuş token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

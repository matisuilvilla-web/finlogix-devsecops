"""Autenticación y validación JWT para LogixPay-API."""

from datetime import datetime, timedelta, timezone
import hmac

from fastapi import HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import JWT_ALGORITHM, JWT_ISSUER, get_jwt_expire_minutes
from app.secrets import SecretConfig, SecretUnavailableError, get_secret_config

_bearer_scheme = HTTPBearer(auto_error=False)


def verify_credentials(username: str, password: str, cfg: SecretConfig) -> bool:
    """Verifica credenciales en tiempo constante según la fuente de secretos."""
    clean_user = username.strip()
    if not clean_user or not password:
        return False

    if cfg.source == "local-mock":
        if len(password.strip()) < 4:
            return False
        if cfg.username is not None:
            return hmac.compare_digest(clean_user, cfg.username)
        return True

    if cfg.password is None:
        return False

    password_ok = hmac.compare_digest(password, cfg.password)
    if cfg.username is not None:
        user_ok = hmac.compare_digest(clean_user, cfg.username)
        return password_ok and user_ok

    return password_ok


def create_access_token(subject: str, cfg: SecretConfig) -> tuple[str, int]:
    """Emite un JWT firmado HS256 y retorna (token, expires_in_seconds)."""
    expire_minutes = get_jwt_expire_minutes()
    expires_in = expire_minutes * 60
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=expire_minutes),
        "role": "operador_logistica",
        "auth_source": cfg.source,
    }
    token = jwt.encode(payload, cfg.jwt_signing_key, algorithm=JWT_ALGORITHM)
    return token, expires_in


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Security(_bearer_scheme),
) -> dict:
    """Dependencia FastAPI que valida el Bearer JWT entrante."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token Bearer requerido",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        cfg = get_secret_config()
    except SecretUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de autenticación no disponible",
        ) from exc

    try:
        payload = jwt.decode(
            credentials.credentials,
            cfg.jwt_signing_key,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
        return payload
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expirado",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

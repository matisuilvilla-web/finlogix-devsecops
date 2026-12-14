"""Lectura en runtime de credenciales y clave JWT desde AWS Secrets Manager."""

from dataclasses import dataclass
import hashlib
import json
import os
import secrets
import time

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.config import get_aws_region, get_secret_arn, get_secret_cache_ttl, is_local_mock_enabled


class SecretUnavailableError(RuntimeError):
    """Error lanzado cuando el secreto requerido no está disponible (fail-closed)."""


@dataclass(frozen=True)
class SecretConfig:
    """Configuración criptográfica y de credenciales resuelta en runtime."""

    username: str | None
    password: str | None
    jwt_signing_key: str
    source: str


_aws_secret_cache: tuple[str, float, SecretConfig] | None = None
_local_mock_signing_key: str = secrets.token_hex(32)


def clear_secret_cache() -> None:
    """Limpia el caché en memoria del secreto de AWS (útil en pruebas unitarias)."""
    global _aws_secret_cache
    _aws_secret_cache = None


def _derive_jwt_key(base_material: str) -> str:
    """Deriva una clave HMAC SHA-256 de 256 bits a partir del secreto base."""
    return hashlib.sha256(f"finlogix-logixpay-jwt:{base_material}".encode("utf-8")).hexdigest()


def _parse_secret_string(raw: str) -> SecretConfig:
    """Parsea un secreto JSON o texto plano obtenido de AWS Secrets Manager."""
    cleaned = raw.strip()
    if not cleaned:
        raise SecretUnavailableError("El secreto recuperado está vacío")

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict):
        username_val = parsed.get("username")
        username = str(username_val).strip() if username_val is not None else None
        if username == "":
            username = None

        password_val = parsed.get("password") or parsed.get("api_secret") or parsed.get("secret")
        password = str(password_val) if password_val is not None else None

        jwt_secret_val = parsed.get("jwt_secret")
        jwt_secret = str(jwt_secret_val).strip() if jwt_secret_val is not None else ""

        if not jwt_secret:
            if not password:
                raise SecretUnavailableError("El secreto JSON no contiene clave de firma ni contraseña")
            jwt_secret = _derive_jwt_key(password)

        return SecretConfig(
            username=username,
            password=password,
            jwt_signing_key=jwt_secret,
            source="aws-secrets-manager",
        )

    return SecretConfig(
        username=None,
        password=cleaned,
        jwt_signing_key=_derive_jwt_key(cleaned),
        source="aws-secrets-manager",
    )


def get_secret_config() -> SecretConfig:
    """Resuelve el secreto en runtime desde modo local controlado o AWS Secrets Manager."""
    global _aws_secret_cache

    if is_local_mock_enabled():
        mock_user = os.getenv("LOCAL_MOCK_USER", "").strip() or None
        return SecretConfig(
            username=mock_user,
            password=None,
            jwt_signing_key=_local_mock_signing_key,
            source="local-mock",
        )

    secret_arn = get_secret_arn()
    if not secret_arn:
        raise SecretUnavailableError("SECRET_ARN no configurado y modo mock local desactivado")

    now = time.monotonic()
    if _aws_secret_cache is not None:
        cached_arn, expires_at, cached_cfg = _aws_secret_cache
        if cached_arn == secret_arn and now < expires_at:
            return cached_cfg

    try:
        client = boto3.client("secretsmanager", region_name=get_aws_region())
        response = client.get_secret_value(SecretId=secret_arn)
    except (BotoCoreError, ClientError) as exc:
        raise SecretUnavailableError("No se pudo recuperar el secreto desde AWS Secrets Manager") from exc

    secret_raw = response.get("SecretString")
    if secret_raw is None and response.get("SecretBinary") is not None:
        secret_raw = response["SecretBinary"].decode("utf-8")

    if not secret_raw:
        raise SecretUnavailableError("Respuesta de Secrets Manager sin contenido")

    cfg = _parse_secret_string(secret_raw)
    ttl = max(get_secret_cache_ttl(), 0)
    if ttl > 0:
        _aws_secret_cache = (secret_arn, now + ttl, cfg)
    return cfg

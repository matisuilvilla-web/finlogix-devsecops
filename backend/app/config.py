"""Configuración dinámica basada en variables de entorno para LogixPay-API."""

import os

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "logixpay-api"


def get_aws_region() -> str:
    """Retorna la región AWS configurada (exclusivamente us-east-1 por defecto)."""
    return os.getenv("AWS_REGION", "us-east-1").strip() or "us-east-1"


def get_secret_arn() -> str:
    """Retorna el ARN o nombre del secreto en AWS Secrets Manager."""
    return os.getenv("SECRET_ARN", "").strip()


def is_local_mock_enabled() -> bool:
    """Indica si el modo de prueba local sin AWS Secrets Manager está habilitado."""
    return os.getenv("LOCAL_MOCK_SECRET", "false").strip().lower() == "true"


def get_jwt_expire_minutes() -> int:
    """Retorna el tiempo de vida en minutos para los tokens JWT emitidos."""
    return int(os.getenv("JWT_EXPIRE_MINUTES", "60"))


def get_secret_cache_ttl() -> int:
    """Retorna el TTL en segundos del caché en memoria para secretos de AWS."""
    return int(os.getenv("SECRET_CACHE_TTL_SECONDS", "300"))


def get_imds_timeout() -> float:
    """Retorna el timeout en segundos para consultas IMDSv2."""
    return float(os.getenv("IMDS_TIMEOUT_SECONDS", "0.5"))

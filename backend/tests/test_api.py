"""Pruebas unitarias de LogixPay-API (IMDSv2, Secrets Manager, JWT y endpoints)."""

from datetime import datetime, timedelta, timezone
import json
import secrets
import urllib.error

from fastapi.testclient import TestClient
import jwt
import pytest

from app.config import JWT_ALGORITHM, JWT_ISSUER
from app.imds import get_availability_zone
from app.main import app
from app.secrets import clear_secret_cache, get_secret_config


@pytest.fixture(autouse=True)
def _reset_caches(monkeypatch):
    """Limpia cachés de IMDSv2 y Secrets Manager y desactiva mock por defecto."""
    get_availability_zone.cache_clear()
    clear_secret_cache()
    monkeypatch.delenv("LOCAL_MOCK_SECRET", raising=False)
    monkeypatch.delenv("LOCAL_MOCK_USER", raising=False)
    monkeypatch.delenv("SECRET_ARN", raising=False)
    yield
    get_availability_zone.cache_clear()
    clear_secret_cache()


class _FakeUrllibResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_health_imds_fallback_local(monkeypatch):
    """Si IMDSv2 no responde, /health retorna availability_zone='local'."""
    def _fail_urlopen(*args, **kwargs):
        raise urllib.error.URLError("IMDS unreachable")

    monkeypatch.setattr("app.imds.urllib.request.urlopen", _fail_urlopen)

    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "LogixPay-API"
    assert data["availability_zone"] == "local"
    assert isinstance(data["hostname"], str) and len(data["hostname"]) > 0


def test_health_imds_v2_success(monkeypatch):
    """Si IMDSv2 responde, /health retorna la AZ obtenida tras el token PUT."""
    calls = []

    def _fake_urlopen(req, timeout=0.5):
        calls.append((req.get_method(), req.full_url, dict(req.header_items())))
        if req.get_method() == "PUT":
            return _FakeUrllibResponse(b"imds-session-token")
        return _FakeUrllibResponse(b"us-east-1a")

    monkeypatch.setattr("app.imds.urllib.request.urlopen", _fake_urlopen)

    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["availability_zone"] == "us-east-1a"
    assert len(calls) == 2
    assert calls[0][0] == "PUT"
    assert calls[1][0] == "GET"


def test_login_fail_closed_without_secret_arn(monkeypatch):
    """Sin SECRET_ARN y sin LOCAL_MOCK_SECRET=true el login falla cerrado (503)."""
    monkeypatch.setattr("app.imds.urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("no imds")))
    client = TestClient(app)
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operador.cl", "password": secrets.token_hex(12)},
    )
    assert resp.status_code == 503


def test_login_and_liquidaciones_with_secrets_manager_mock(monkeypatch):
    """Flujo completo de login y consulta protegida leyendo secreto desde boto3 mock."""
    monkeypatch.setattr("app.imds.urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("no imds")))
    monkeypatch.setenv("SECRET_ARN", "arn:aws:secretsmanager:us-east-1:123456789012:secret:finlogix/api-AbCdEf")
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    runtime_password = secrets.token_hex(12)
    runtime_jwt_key = secrets.token_hex(32)
    secret_payload = json.dumps(
        {
            "username": "operador.finlogix",
            "password": runtime_password,
            "jwt_secret": runtime_jwt_key,
        }
    )

    class _FakeSecretsClient:
        def get_secret_value(self, SecretId: str):
            assert SecretId.startswith("arn:aws:secretsmanager:us-east-1:")
            return {"SecretString": secret_payload}

    monkeypatch.setattr("app.secrets.boto3.client", lambda service, region_name: _FakeSecretsClient())

    client = TestClient(app)

    bad_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operador.finlogix", "password": secrets.token_hex(12)},
    )
    assert bad_resp.status_code == 401

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "operador.finlogix", "password": runtime_password},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()
    assert login_data["token_type"] == "bearer"
    assert login_data["auth_source"] == "aws-secrets-manager"
    assert login_data["availability_zone"] == "local"

    token = login_data["access_token"]
    liq_resp = client.get(
        "/api/v1/liquidaciones",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert liq_resp.status_code == 200
    liq_data = liq_resp.json()
    assert liq_data["empresa"] == "FinLogix Austral SpA"
    assert liq_data["usuario"] == "operador.finlogix"
    assert liq_data["availability_zone"] == "local"
    assert liq_data["total_registros"] >= 1
    assert len(liq_data["liquidaciones"]) == liq_data["total_registros"]


def test_login_and_liquidaciones_with_local_mock(monkeypatch):
    """Cuando LOCAL_MOCK_SECRET=true permite login local y emisión de JWT."""
    monkeypatch.setattr("app.imds.urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("no imds")))
    monkeypatch.setenv("LOCAL_MOCK_SECRET", "true")

    client = TestClient(app)
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "qa.local", "password": secrets.token_hex(8)},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()
    assert login_data["auth_source"] == "local-mock"

    liq_resp = client.get(
        "/api/v1/liquidaciones",
        headers={"Authorization": f"Bearer {login_data['access_token']}"},
    )
    assert liq_resp.status_code == 200
    assert liq_resp.json()["usuario"] == "qa.local"


def test_liquidaciones_rejects_missing_invalid_and_expired_tokens(monkeypatch):
    """La ruta protegida rechaza peticiones sin token, con token inválido o expirado."""
    monkeypatch.setenv("LOCAL_MOCK_SECRET", "true")
    client = TestClient(app)

    no_auth = client.get("/api/v1/liquidaciones")
    assert no_auth.status_code == 401

    invalid_auth = client.get(
        "/api/v1/liquidaciones",
        headers={"Authorization": "Bearer not-a-valid-jwt"},
    )
    assert invalid_auth.status_code == 401

    cfg = get_secret_config()
    expired_payload = {
        "sub": "operador.expirado",
        "iss": JWT_ISSUER,
        "iat": datetime.now(timezone.utc) - timedelta(hours=2),
        "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
    }
    expired_token = jwt.encode(expired_payload, cfg.jwt_signing_key, algorithm=JWT_ALGORITHM)

    expired_auth = client.get(
        "/api/v1/liquidaciones",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired_auth.status_code == 401

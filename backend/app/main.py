"""Aplicación FastAPI LogixPay-API de FinLogix Austral SpA."""

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.auth import create_access_token, get_current_user, verify_credentials
from app.imds import get_node_metadata
from app.secrets import SecretUnavailableError, get_secret_config

app = FastAPI(
    title="LogixPay-API",
    version="1.0.0",
    description="API de liquidaciones de carga de FinLogix Austral SpA",
)


class LoginRequest(BaseModel):
    """Carga útil de autenticación para LogixPay-API."""

    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


LIQUIDACIONES_MOCK: tuple[dict, ...] = (
    {
        "id": "LIQ-2026-0101",
        "guia_despacho": "GD-994120",
        "ruta": "San Antonio -> Santiago (Centro Logístico ENEA)",
        "transportista": "Transportes Pacífico Sur Ltda.",
        "monto_clp": 1850000,
        "estado": "APROBADA",
        "fecha": "2026-12-10",
    },
    {
        "id": "LIQ-2026-0102",
        "guia_despacho": "GD-994185",
        "ruta": "Valparaíso -> Los Andes (Puerto Terrestre)",
        "transportista": "Logística Cordillera S.A.",
        "monto_clp": 2430000,
        "estado": "LIQUIDADA",
        "fecha": "2026-12-11",
    },
    {
        "id": "LIQ-2026-0103",
        "guia_despacho": "GD-994210",
        "ruta": "Talcahuano -> Puerto Montt (Cabotaje Sur)",
        "transportista": "Naviera Austral Express",
        "monto_clp": 4120000,
        "estado": "EN_REVISION",
        "fecha": "2026-12-12",
    },
    {
        "id": "LIQ-2026-0104",
        "guia_despacho": "GD-994267",
        "ruta": "Antofagasta -> Mejillones (Corredor Minero)",
        "transportista": "Carga Norte SpA",
        "monto_clp": 3190000,
        "estado": "LIQUIDADA",
        "fecha": "2026-12-13",
    },
    {
        "id": "LIQ-2026-0105",
        "guia_despacho": "GD-994302",
        "ruta": "Punta Arenas -> Puerto Natales (Zona Austral)",
        "transportista": "Magallanes Freight SpA",
        "monto_clp": 2760000,
        "estado": "APROBADA",
        "fecha": "2026-12-14",
    },
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Agrega cabeceras HTTP de endurecimiento en todas las respuestas."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
def health_check() -> dict[str, str]:
    """Endpoint de salud para ALB Target Group y verificación Multi-AZ."""
    meta = get_node_metadata()
    return {
        "status": "ok",
        "service": "LogixPay-API",
        "hostname": meta["hostname"],
        "availability_zone": meta["availability_zone"],
    }


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest) -> dict:
    """Autentica al operador usando secretos resueltos en runtime y emite un JWT."""
    try:
        cfg = get_secret_config()
    except SecretUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de autenticación no disponible",
        ) from exc

    if not verify_credentials(payload.username, payload.password, cfg):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas",
        )

    token, expires_in = create_access_token(payload.username.strip(), cfg)
    meta = get_node_metadata()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "auth_source": cfg.source,
        "hostname": meta["hostname"],
        "availability_zone": meta["availability_zone"],
    }


@app.get("/api/v1/liquidaciones")
def list_liquidaciones(current_user: dict = Depends(get_current_user)) -> dict:
    """Retorna liquidaciones de carga simuladas junto con identidad del nodo y AZ."""
    meta = get_node_metadata()
    return {
        "empresa": "FinLogix Austral SpA",
        "usuario": current_user.get("sub"),
        "hostname": meta["hostname"],
        "availability_zone": meta["availability_zone"],
        "total_registros": len(LIQUIDACIONES_MOCK),
        "moneda": "CLP",
        "liquidaciones": list(LIQUIDACIONES_MOCK),
    }

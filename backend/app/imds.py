"""Consulta de metadatos de instancia EC2 vía IMDSv2 con fallback seguro."""

from functools import lru_cache
import socket
import urllib.error
import urllib.request

from app.config import get_imds_timeout

_IMDS_TOKEN_URL = "http://169.254.169.254/latest/api/token"
_IMDS_AZ_URL = "http://169.254.169.254/latest/meta-data/placement/availability-zone"


def get_hostname() -> str:
    """Retorna el nombre de host del nodo o contenedor actual."""
    return socket.gethostname()


@lru_cache(maxsize=1)
def get_availability_zone() -> str:
    """Obtiene la Zona de Disponibilidad desde IMDSv2 o retorna 'local' como fallback."""
    timeout = get_imds_timeout()
    try:
        token_req = urllib.request.Request(
            _IMDS_TOKEN_URL,
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
        )
        with urllib.request.urlopen(token_req, timeout=timeout) as token_resp:
            token = token_resp.read().decode("utf-8").strip()

        if not token:
            return "local"

        az_req = urllib.request.Request(
            _IMDS_AZ_URL,
            method="GET",
            headers={"X-aws-ec2-metadata-token": token},
        )
        with urllib.request.urlopen(az_req, timeout=timeout) as az_resp:
            az = az_resp.read().decode("utf-8").strip()

        return az or "local"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return "local"


def get_node_metadata() -> dict[str, str]:
    """Retorna hostname y availability_zone del nodo actual."""
    return {
        "hostname": get_hostname(),
        "availability_zone": get_availability_zone(),
    }

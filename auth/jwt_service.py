"""
Generación y validación de tokens JWT.
"""
import os
import uuid
from datetime import datetime, timedelta
from typing import Optional
from jose import JWTError, jwt

JWT_SECRET = os.getenv("JWT_SECRET", "travelhub-dev-secret-2026")
ALGORITMO = "HS256"
EXPIRACION_HORAS = 8


def generar_token(username: str, role: str = "admin") -> str:
    ahora = datetime.utcnow()
    payload = {
        "sub": username, "role": role,
        "iat": ahora, "exp": ahora + timedelta(hours=EXPIRACION_HORAS),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=ALGORITMO)


def validar_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[ALGORITMO])
    except JWTError:
        return None

"""
TravelHub - users-services
Microservicio de autenticación con Chain of Responsibility (AH008).
"""
from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime

from database import get_db, init_db
from auth.chain import construir_cadena_auth
from auth.filters.base_filter import AuthRequest
from auth.jwt_service import validar_token
from audit.audit_logger import registrar_intento
from models import AuthAuditLog, BlockedIP, AdminUser

app = FastAPI(
    title="TravelHub - users-services",
    description="Microservicio de autenticación con Chain of Responsibility (AH008)",
    version="1.0.0",
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class LoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: str
    client_ip: str = "127.0.0.1"


class BlockIPRequest(BaseModel):
    ip: str
    reason: str = "Bloqueada manualmente"
    expires_hours: Optional[int] = None


def verificar_token(authorization: str = Header(...)):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token inválido")
    payload = validar_token(authorization.split(" ")[1])
    if not payload:
        raise HTTPException(status_code=401, detail="Token expirado o inválido")
    return payload


@app.on_event("startup")
def startup():
    init_db()


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "users-services", "timestamp": datetime.utcnow().isoformat()}


@app.post("/auth/admin/login")
def login_admin(body: LoginRequest, user_agent: Optional[str] = Header(None), db: Session = Depends(get_db)):
    auth_request = AuthRequest(
        username=body.username, password=body.password,
        mfa_code=body.mfa_code, client_ip=body.client_ip,
        user_agent=user_agent or "",
    )
    cadena = construir_cadena_auth()
    resultado = cadena.handle(auth_request, db)
    registrar_intento(auth_request, resultado, db)

    if resultado.success:
        return {"access_token": resultado.token, "token_type": "bearer", "expires_in": 28800}

    raise HTTPException(
        status_code=resultado.http_status,
        detail={"blocked": resultado.blocked, "reason": resultado.reason,
                "filter": resultado.filter_name, "message": resultado.message},
    )


@app.get("/auth/admin/audit-log")
def obtener_audit_log(payload: dict = Depends(verificar_token), db: Session = Depends(get_db)):
    logs = db.query(AuthAuditLog).order_by(AuthAuditLog.timestamp.desc()).limit(100).all()
    return [{"id": l.id, "timestamp": l.timestamp.isoformat(), "ip": l.ip,
             "username": l.username, "filter_stopped_at": l.filter_stopped_at,
             "reason": l.reason, "success": l.success} for l in logs]


@app.post("/admin/block-ip")
def bloquear_ip(body: BlockIPRequest, payload: dict = Depends(verificar_token), db: Session = Depends(get_db)):
    from datetime import timedelta
    expires_at = datetime.utcnow() + timedelta(hours=body.expires_hours) if body.expires_hours else None
    db.add(BlockedIP(ip=body.ip, reason=body.reason, expires_at=expires_at))
    db.commit()
    return {"message": f"IP {body.ip} bloqueada exitosamente"}


@app.delete("/admin/users/{username}/unlock")
def desbloquear_usuario(username: str, payload: dict = Depends(verificar_token), db: Session = Depends(get_db)):
    admin = db.query(AdminUser).filter_by(username=username).first()
    if not admin:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    admin.failed_attempts = 0
    admin.locked_until = None
    db.commit()
    return {"message": f"Cuenta {username} desbloqueada exitosamente"}

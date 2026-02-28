"""
Registro de auditoría - 100% de trazabilidad requerida por AH008.
"""
from datetime import datetime
from auth.filters.base_filter import AuthRequest, AuthResult
from models import AuthAuditLog


def registrar_intento(request: AuthRequest, resultado: AuthResult, db):
    log = AuthAuditLog(
        timestamp=datetime.utcnow(),
        ip=request.client_ip,
        username=request.username,
        filter_stopped_at=resultado.filter_name,
        reason=resultado.reason,
        success=resultado.success,
        user_agent=request.user_agent,
    )
    db.add(log)
    db.commit()

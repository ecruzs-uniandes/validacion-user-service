"""
Filtro 3: Validación de credenciales con bcrypt.
Bloquea cuenta tras 3 intentos fallidos (15 minutos).
"""
from datetime import datetime, timedelta
from passlib.context import CryptContext
from auth.filters.base_filter import AuthFilter, AuthRequest, AuthResult
from models import AdminUser

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
MAX_INTENTOS_FALLIDOS = 3
MINUTOS_BLOQUEO = 15


class CredentialsFilter(AuthFilter):
    def handle(self, request: AuthRequest, db) -> AuthResult:
        respuesta_invalida = AuthResult(
            success=False, blocked=True, reason="invalid_credentials",
            filter_name="CredentialsFilter",
            message="Credenciales inválidas.",
            http_status=401,
        )

        admin = db.query(AdminUser).filter_by(username=request.username).first()
        if not admin or not admin.is_active:
            return respuesta_invalida

        if admin.locked_until and admin.locked_until > datetime.utcnow():
            tiempo_restante = int((admin.locked_until - datetime.utcnow()).total_seconds() / 60)
            return AuthResult(
                success=False, blocked=True, reason="account_locked",
                filter_name="CredentialsFilter",
                message=f"Cuenta bloqueada. Reintente en ~{tiempo_restante} minutos.",
                http_status=423,
            )

        if not pwd_context.verify(request.password, admin.hashed_password):
            admin.failed_attempts += 1
            if admin.failed_attempts >= MAX_INTENTOS_FALLIDOS:
                admin.locked_until = datetime.utcnow() + timedelta(minutes=MINUTOS_BLOQUEO)
                db.commit()
                return AuthResult(
                    success=False, blocked=True, reason="account_locked",
                    filter_name="CredentialsFilter",
                    message=f"Cuenta bloqueada por {MINUTOS_BLOQUEO} minutos.",
                    http_status=423,
                )
            db.commit()
            return respuesta_invalida

        admin.failed_attempts = 0
        admin.locked_until = None
        db.commit()
        return self.pass_to_next(request, db)

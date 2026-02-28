"""
Filtro 4: Validación MFA (TOTP). Último filtro: si pasa, genera JWT.
"""
import pyotp
from auth.filters.base_filter import AuthFilter, AuthRequest, AuthResult
from auth.jwt_service import generar_token
from models import AdminUser


class MFAFilter(AuthFilter):
    def handle(self, request: AuthRequest, db) -> AuthResult:
        admin = db.query(AdminUser).filter_by(username=request.username).first()
        if not admin:
            return AuthResult(
                success=False, blocked=True, reason="invalid_mfa",
                filter_name="MFAFilter", message="Error en validación MFA.", http_status=401,
            )

        totp = pyotp.TOTP(admin.mfa_secret)
        if not totp.verify(request.mfa_code, valid_window=1):
            return AuthResult(
                success=False, blocked=True, reason="invalid_mfa",
                filter_name="MFAFilter", message="Código MFA inválido o expirado.", http_status=401,
            )

        token = generar_token(username=admin.username, role="admin")
        return AuthResult(success=True, blocked=False, token=token, message="Autenticación exitosa.", http_status=200)

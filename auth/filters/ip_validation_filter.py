"""
Filtro 2: Validación de IP - blacklist y whitelist
"""
from datetime import datetime
from auth.filters.base_filter import AuthFilter, AuthRequest, AuthResult
from models import BlockedIP, AllowedIP


class IPValidationFilter(AuthFilter):
    def handle(self, request: AuthRequest, db) -> AuthResult:
        ip = request.client_ip
        ahora = datetime.utcnow()

        registro_bloqueado = (
            db.query(BlockedIP)
            .filter(BlockedIP.ip == ip)
            .filter((BlockedIP.expires_at == None) | (BlockedIP.expires_at > ahora))
            .first()
        )
        if registro_bloqueado:
            return AuthResult(
                success=False, blocked=True, reason="ip_blocked",
                filter_name="IPValidationFilter",
                message=f"Acceso denegado para la IP {ip}.",
                http_status=403,
            )

        total_whitelist = db.query(AllowedIP).count()
        if total_whitelist > 0:
            ip_permitida = db.query(AllowedIP).filter(AllowedIP.ip == ip).first()
            if not ip_permitida:
                return AuthResult(
                    success=False, blocked=True, reason="ip_not_whitelisted",
                    filter_name="IPValidationFilter",
                    message=f"La IP {ip} no está autorizada.",
                    http_status=403,
                )

        return self.pass_to_next(request, db)

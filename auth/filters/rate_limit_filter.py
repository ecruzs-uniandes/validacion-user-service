"""
Filtro 1: Rate Limit - máximo 5 intentos por IP en 60 segundos
"""
import time
from collections import defaultdict
from typing import Dict, List
from auth.filters.base_filter import AuthFilter, AuthRequest, AuthResult

_attempt_store: Dict[str, List[float]] = defaultdict(list)
VENTANA_SEGUNDOS = 60
MAX_INTENTOS = 5


class RateLimitFilter(AuthFilter):
    def handle(self, request: AuthRequest, db) -> AuthResult:
        ip = request.client_ip
        ahora = time.time()
        _attempt_store[ip] = [t for t in _attempt_store[ip] if ahora - t < VENTANA_SEGUNDOS]

        if len(_attempt_store[ip]) >= MAX_INTENTOS:
            tiempo_restante = int(VENTANA_SEGUNDOS - (ahora - _attempt_store[ip][0]))
            return AuthResult(
                success=False, blocked=True, reason="rate_limit",
                filter_name="RateLimitFilter",
                message=f"Demasiados intentos. Reintente en {tiempo_restante} segundos.",
                http_status=429,
            )

        _attempt_store[ip].append(ahora)
        return self.pass_to_next(request, db)

    @staticmethod
    def reset_ip(ip: str):
        if ip in _attempt_store:
            del _attempt_store[ip]

    @staticmethod
    def reset_all():
        _attempt_store.clear()

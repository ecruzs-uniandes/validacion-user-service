"""
Clase abstracta base - Patrón GoF Chain of Responsibility (AH008)
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass
class AuthRequest:
    username: str
    password: str
    mfa_code: str
    client_ip: str
    user_agent: str = ""


@dataclass
class AuthResult:
    success: bool
    blocked: bool = False
    reason: Optional[str] = None
    filter_name: Optional[str] = None
    token: Optional[str] = None
    message: str = ""
    http_status: int = 200


class AuthFilter(ABC):
    def __init__(self):
        self._next_filter: Optional["AuthFilter"] = None

    def set_next(self, next_filter: "AuthFilter") -> "AuthFilter":
        self._next_filter = next_filter
        return next_filter

    @abstractmethod
    def handle(self, request: AuthRequest, db) -> AuthResult:
        pass

    def pass_to_next(self, request: AuthRequest, db) -> AuthResult:
        if self._next_filter:
            return self._next_filter.handle(request, db)
        return AuthResult(success=True, blocked=False, message="Todos los filtros superados.", http_status=200)

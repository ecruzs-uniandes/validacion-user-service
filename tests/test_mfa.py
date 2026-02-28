"""Tests para MFAFilter - AH008"""
from auth.filters.mfa_filter import MFAFilter
from auth.filters.base_filter import AuthRequest
from tests.conftest import get_valid_mfa_code


def make_request(mfa_code="000000"):
    return AuthRequest(username="admin_test", password="Admin@2026!", mfa_code=mfa_code, client_ip="192.168.1.1")


class TestMFAFilter:
    def test_codigo_valido_genera_jwt(self, db):
        r = MFAFilter().handle(make_request(mfa_code=get_valid_mfa_code()), db)
        assert r.success and r.token is not None and r.http_status == 200

    def test_codigo_invalido_bloqueado(self, db):
        r = MFAFilter().handle(make_request(mfa_code="000000"), db)
        assert r.blocked and r.reason == "invalid_mfa" and r.http_status == 401

    def test_codigo_aleatorio_bloqueado(self, db):
        r = MFAFilter().handle(make_request(mfa_code="123456"), db)
        assert r.blocked and r.reason == "invalid_mfa"

    def test_jwt_contiene_campos_requeridos(self, db):
        from auth.jwt_service import validar_token
        r = MFAFilter().handle(make_request(mfa_code=get_valid_mfa_code()), db)
        payload = validar_token(r.token)
        assert payload["sub"] == "admin_test" and payload["role"] == "admin"
        assert "exp" in payload and "jti" in payload

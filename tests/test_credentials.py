"""Tests para CredentialsFilter - AH008"""
import pytest
from datetime import datetime, timedelta
from auth.filters.credentials_filter import CredentialsFilter
from auth.filters.base_filter import AuthRequest
from models import AdminUser


def make_request(username="admin_test", password="Admin@2026!"):
    return AuthRequest(username=username, password=password, mfa_code="000000", client_ip="192.168.1.1")


class TestCredentialsFilter:
    def test_credenciales_correctas_pasan(self, db):
        assert CredentialsFilter().handle(make_request(), db).filter_name != "CredentialsFilter"

    def test_contrasena_incorrecta_bloqueada(self, db):
        r = CredentialsFilter().handle(make_request(password="Mal!"), db)
        assert r.blocked and r.reason == "invalid_credentials" and r.http_status == 401

    def test_usuario_inexistente_mismo_mensaje(self, db):
        r = CredentialsFilter().handle(make_request(username="no_existe"), db)
        assert r.blocked and r.reason == "invalid_credentials"

    def test_tres_fallos_bloquean_cuenta(self, db):
        f = CredentialsFilter()
        for _ in range(3):
            f.handle(make_request(password="Mala!"), db)
        r = f.handle(make_request(), db)
        assert r.blocked and r.reason == "account_locked" and r.http_status == 423

    def test_cuenta_bloqueada_rechazada(self, db):
        admin = db.query(AdminUser).filter_by(username="admin_test").first()
        admin.locked_until = datetime.utcnow() + timedelta(minutes=10)
        db.commit()
        r = CredentialsFilter().handle(make_request(), db)
        assert r.blocked and r.reason == "account_locked"

    def test_usuario_inactivo_bloqueado(self, db):
        r = CredentialsFilter().handle(make_request(username="admin_inactive", password="pass"), db)
        assert r.blocked

    def test_exito_resetea_intentos(self, db):
        admin = db.query(AdminUser).filter_by(username="admin_test").first()
        admin.failed_attempts = 2
        db.commit()
        CredentialsFilter().handle(make_request(), db)
        db.refresh(admin)
        assert admin.failed_attempts == 0

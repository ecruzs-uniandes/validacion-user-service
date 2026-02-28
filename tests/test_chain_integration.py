"""
Tests de integración de la cadena completa - AH008
HIPÓTESIS: 100% de intentos ilegítimos son bloqueados.
"""
import pytest
from auth.chain import construir_cadena_auth
from auth.filters.rate_limit_filter import RateLimitFilter
from auth.filters.base_filter import AuthRequest
from audit.audit_logger import registrar_intento
from models import AuthAuditLog
from tests.conftest import get_valid_mfa_code


def make_request(username="admin_test", password="Admin@2026!", mfa="", ip="192.168.10.1"):
    return AuthRequest(username=username, password=password,
                       mfa_code=mfa or get_valid_mfa_code(), client_ip=ip)


@pytest.fixture(autouse=True)
def limpiar():
    RateLimitFilter.reset_all()
    yield
    RateLimitFilter.reset_all()


class TestCadenaCompleta:
    def test_happy_path_completo(self, db):
        r = construir_cadena_auth().handle(make_request(), db)
        assert r.success and r.token is not None and not r.blocked

    def test_cadena_detiene_en_rate_limit(self, db):
        cadena = construir_cadena_auth()
        ip = "10.20.30.40"
        for _ in range(5):
            cadena.handle(make_request(ip=ip), db)
        r = cadena.handle(make_request(ip=ip), db)
        assert r.blocked and r.filter_name == "RateLimitFilter" and r.http_status == 429

    def test_cadena_detiene_en_ip_validation(self, db):
        r = construir_cadena_auth().handle(make_request(ip="10.0.0.99"), db)
        assert r.blocked and r.filter_name == "IPValidationFilter" and r.http_status == 403

    def test_cadena_detiene_en_credentials(self, db):
        r = construir_cadena_auth().handle(make_request(password="Incorrecta!"), db)
        assert r.blocked and r.filter_name == "CredentialsFilter" and r.http_status == 401

    def test_cadena_detiene_en_mfa(self, db):
        r = construir_cadena_auth().handle(make_request(mfa="000000"), db)
        assert r.blocked and r.filter_name == "MFAFilter" and r.http_status == 401

    def test_audit_registra_todos_los_intentos(self, db):
        cadena = construir_cadena_auth()
        requests = [
            make_request(),
            make_request(password="Mala"),
            make_request(mfa="000000"),
            make_request(ip="10.0.0.99"),
        ]
        for req in requests:
            registrar_intento(req, cadena.handle(req, db), db)
        assert db.query(AuthAuditLog).count() == len(requests)

    def test_hipotesis_ah008_100_por_ciento(self, db):
        """
        HIPÓTESIS PRINCIPAL AH008:
        40 intentos ilegítimos → 100% deben ser bloqueados.
        """
        cadena = construir_cadena_auth()
        ilegitimos = (
            [make_request(password="Hack!", ip=f"172.16.{i}.1") for i in range(10)] +
            [make_request(mfa="999999", ip=f"172.17.{i}.1") for i in range(10)] +
            [make_request(ip="10.0.0.99") for _ in range(10)] +
            [make_request(username=f"hacker_{i}", ip=f"172.18.{i}.1") for i in range(10)]
        )
        bloqueados = sum(1 for req in ilegitimos if cadena.handle(req, db).blocked)
        total = len(ilegitimos)
        pct = (bloqueados / total) * 100

        print(f"\n{'='*50}")
        print(f"  RESULTADO HIPÓTESIS AH008")
        print(f"  Intentos ilegítimos: {total}")
        print(f"  Bloqueados:          {bloqueados}")
        print(f"  Porcentaje:          {pct:.1f}%")
        print(f"  Estado: {'✅ VALIDADA' if pct == 100 else '❌ REFUTADA'}")
        print(f"{'='*50}\n")

        assert pct == 100.0, f"AH008 REFUTADA: solo {pct:.1f}% de intentos bloqueados"

    def test_sin_falsos_positivos(self, db):
        r = construir_cadena_auth().handle(make_request(), db)
        assert r.success and r.token is not None

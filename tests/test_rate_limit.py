"""Tests para RateLimitFilter - AH008"""
import pytest
from auth.filters.rate_limit_filter import RateLimitFilter
from auth.filters.base_filter import AuthRequest


def make_request(ip="192.168.1.1"):
    return AuthRequest(username="x", password="x", mfa_code="000000", client_ip=ip)


@pytest.fixture(autouse=True)
def limpiar():
    RateLimitFilter.reset_all()
    yield
    RateLimitFilter.reset_all()


class TestRateLimitFilter:
    def test_primer_intento_pasa(self, db):
        resultado = RateLimitFilter().handle(make_request(), db)
        assert resultado.filter_name != "RateLimitFilter"

    def test_cinco_intentos_pasan(self, db):
        f = RateLimitFilter()
        for i in range(5):
            assert f.handle(make_request(), db).filter_name != "RateLimitFilter"

    def test_sexto_intento_bloqueado(self, db):
        f = RateLimitFilter()
        for _ in range(5):
            f.handle(make_request(), db)
        r = f.handle(make_request(), db)
        assert r.blocked and r.reason == "rate_limit" and r.http_status == 429

    def test_ips_distintas_no_se_afectan(self, db):
        f = RateLimitFilter()
        for _ in range(5):
            f.handle(make_request("10.10.10.1"), db)
        assert f.handle(make_request("10.10.10.2"), db).filter_name != "RateLimitFilter"

    def test_reset_limpia_intentos(self, db):
        ip = "172.16.0.1"
        f = RateLimitFilter()
        for _ in range(5):
            f.handle(make_request(ip), db)
        RateLimitFilter.reset_ip(ip)
        assert f.handle(make_request(ip), db).filter_name != "RateLimitFilter"

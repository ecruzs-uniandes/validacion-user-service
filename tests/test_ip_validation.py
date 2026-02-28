"""Tests para IPValidationFilter - AH008"""
from auth.filters.ip_validation_filter import IPValidationFilter
from auth.filters.base_filter import AuthRequest


def make_request(ip):
    return AuthRequest(username="admin_test", password="Admin@2026!", mfa_code="000000", client_ip=ip)


class TestIPValidationFilter:
    def test_ip_bloqueada_rechazada(self, db):
        r = IPValidationFilter().handle(make_request("10.0.0.99"), db)
        assert r.blocked and r.reason == "ip_blocked" and r.http_status == 403

    def test_ip_limpia_pasa(self, db):
        r = IPValidationFilter().handle(make_request("192.168.1.100"), db)
        assert r.filter_name != "IPValidationFilter"

    def test_localhost_pasa(self, db):
        r = IPValidationFilter().handle(make_request("127.0.0.1"), db)
        assert r.filter_name != "IPValidationFilter"

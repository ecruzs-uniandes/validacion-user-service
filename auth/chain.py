"""
Constructor de la cadena de filtros - GoF Chain of Responsibility (AH008)
Orden: RateLimitFilter → IPValidationFilter → CredentialsFilter → MFAFilter
"""
from auth.filters.rate_limit_filter import RateLimitFilter
from auth.filters.ip_validation_filter import IPValidationFilter
from auth.filters.credentials_filter import CredentialsFilter
from auth.filters.mfa_filter import MFAFilter


def construir_cadena_auth():
    rate_limit = RateLimitFilter()
    ip_validation = IPValidationFilter()
    credentials = CredentialsFilter()
    mfa = MFAFilter()
    rate_limit.set_next(ip_validation).set_next(credentials).set_next(mfa)
    return rate_limit

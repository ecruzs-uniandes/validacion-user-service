"""
Fixtures compartidos de pytest para el experimento AH008.
"""
import pytest
import pyotp
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from passlib.context import CryptContext
from models import Base, AdminUser, BlockedIP

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
TEST_DATABASE_URL = "sqlite:///:memory:"
MFA_SECRET_TEST = pyotp.random_base32()


@pytest.fixture(scope="session")
def engine():
    eng = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    return eng


@pytest.fixture(scope="function")
def db(engine):
    connection = engine.connect()
    transaction = connection.begin()
    session = sessionmaker(bind=connection)()
    _poblar_datos_prueba(session)
    yield session
    session.close()
    transaction.rollback()
    connection.close()


def _poblar_datos_prueba(session):
    session.add_all([
        AdminUser(username="admin_test", hashed_password=pwd_context.hash("Admin@2026!"),
                  mfa_secret=MFA_SECRET_TEST, is_active=True, failed_attempts=0),
        AdminUser(username="admin_inactive", hashed_password=pwd_context.hash("pass"),
                  mfa_secret=pyotp.random_base32(), is_active=False),
        BlockedIP(ip="10.0.0.99", reason="IP bloqueada de prueba"),
    ])
    session.commit()


def get_valid_mfa_code():
    return pyotp.TOTP(MFA_SECRET_TEST).now()

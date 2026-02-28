"""
Inicialización de la base de datos SQLite para TravelHub - users-services
"""
import pyotp
from passlib.context import CryptContext
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timedelta
from models import Base, AdminUser, BlockedIP, AllowedIP

DATABASE_URL = "sqlite:///./travelhub_auth.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        existing = db.query(AdminUser).filter_by(username="admin_test").first()
        if not existing:
            mfa_secret = pyotp.random_base32()
            admin = AdminUser(
                username="admin_test",
                hashed_password=pwd_context.hash("Admin@2026!"),
                mfa_secret=mfa_secret,
                is_active=True,
                failed_attempts=0,
            )
            admin_inactive = AdminUser(
                username="admin_inactive",
                hashed_password=pwd_context.hash("Inactive@2026!"),
                mfa_secret=pyotp.random_base32(),
                is_active=False,
            )
            blocked = BlockedIP(
                ip="10.0.0.99",
                reason="IP de prueba bloqueada para experimento AH008",
                expires_at=datetime.utcnow() + timedelta(days=365),
            )
            db.add_all([admin, admin_inactive, blocked])
            db.commit()

            print("\n" + "="*60)
            print("  BASE DE DATOS INICIALIZADA - TravelHub users-services")
            print("="*60)
            print(f"  Usuario admin:  admin_test")
            print(f"  Contraseña:     Admin@2026!")
            print(f"  MFA Secret:     {mfa_secret}")
            print(f"  IP bloqueada:   10.0.0.99")
            print("="*60 + "\n")

            with open(".mfa_secret_test", "w") as f:
                f.write(mfa_secret)
        else:
            try:
                with open(".mfa_secret_test", "r") as f:
                    print(f"\n[INFO] MFA Secret actual: {f.read().strip()}\n")
            except FileNotFoundError:
                print(f"\n[INFO] MFA Secret: {existing.mfa_secret}\n")
    finally:
        db.close()


if __name__ == "__main__":
    init_db()

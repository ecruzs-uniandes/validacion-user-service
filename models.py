"""
Modelos SQLAlchemy para la base de datos de TravelHub - users-services
"""
from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()


class AdminUser(Base):
    __tablename__ = "admin_users"
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    mfa_secret = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class BlockedIP(Base):
    __tablename__ = "blocked_ips"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String, nullable=False)
    reason = Column(String, nullable=True)
    blocked_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)


class AllowedIP(Base):
    __tablename__ = "allowed_ips"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String, unique=True, nullable=False)
    description = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class AuthAuditLog(Base):
    __tablename__ = "auth_audit_log"
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    ip = Column(String, nullable=True)
    username = Column(String, nullable=True)
    filter_stopped_at = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    success = Column(Boolean, default=False)
    user_agent = Column(String, nullable=True)

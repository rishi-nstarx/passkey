# models.py
from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text, ForeignKey, JSON, Index
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from datetime import datetime
import uuid

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    username = Column(String(100), unique=True, index=True, nullable=False)
    display_name = Column(String(255), nullable=False)
    user_handle = Column(String(64), unique=True, nullable=False)  # WebAuthn user handle
    
    # Account status
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)
    is_locked = Column(Boolean, default=False)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    last_login = Column(DateTime(timezone=True), nullable=True)
    
    # Relationships
    passkeys = relationship("Passkey", back_populates="user", cascade="all, delete-orphan")
    login_attempts = relationship("LoginAttempt", back_populates="user", cascade="all, delete-orphan")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    
    # Indexes
    __table_args__ = (
        Index('idx_user_email_active', 'email', 'is_active'),
        Index('idx_user_handle', 'user_handle'),
    )

class Passkey(Base):
    __tablename__ = "passkeys"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # WebAuthn data
    credential_id = Column(String(1024), unique=True, nullable=False)  # Base64 encoded
    public_key = Column(Text, nullable=False)  # CBOR encoded public key
    sign_count = Column(Integer, default=0)
    transports = Column(JSON, nullable=True)  # ["usb", "nfc", "ble", "internal"]
    
    # Passkey metadata
    name = Column(String(255), nullable=False)  # User-friendly name
    device_type = Column(String(50), nullable=True)  # "platform", "cross-platform"
    authenticator_guid = Column(String(255), nullable=True)
    
    # Flags
    is_device_bound = Column(Boolean, default=False)  # Platform authenticator
    is_synced = Column(Boolean, default=True)  # Cross-platform/synced
    backup_eligible = Column(Boolean, default=False)
    backup_state = Column(Boolean, default=False)
    
    # Usage tracking
    last_used = Column(DateTime(timezone=True), nullable=True)
    usage_count = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    user = relationship("User", back_populates="passkeys")
    
    # Indexes
    __table_args__ = (
        Index('idx_passkey_credential_id', 'credential_id'),
        Index('idx_passkey_user_id', 'user_id'),
    )

class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Attempt details
    ip_address = Column(String(45), nullable=False)  # IPv6 compatible
    user_agent = Column(Text, nullable=True)
    email_attempted = Column(String(255), nullable=True)
    
    # Result
    success = Column(Boolean, nullable=False)
    failure_reason = Column(String(255), nullable=True)
    passkey_used = Column(String(1024), nullable=True)  # credential_id if successful
    
    # Timestamps
    attempted_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Relationships
    user = relationship("User", back_populates="login_attempts")
    
    # Indexes
    __table_args__ = (
        Index('idx_login_attempt_ip_time', 'ip_address', 'attempted_at'),
        Index('idx_login_attempt_user_time', 'user_id', 'attempted_at'),
    )

class UserSession(Base):
    __tablename__ = "user_sessions"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Session data
    session_id = Column(String(255), unique=True, nullable=False)
    refresh_token = Column(String(255), unique=True, nullable=False)
    
    # Device info
    ip_address = Column(String(45), nullable=False)
    user_agent = Column(Text, nullable=True)
    device_fingerprint = Column(String(255), nullable=True)
    
    # Status
    is_active = Column(Boolean, default=True)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_accessed = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False)
    
    # Relationships
    user = relationship("User", back_populates="sessions")
    
    # Indexes
    __table_args__ = (
        Index('idx_session_id', 'session_id'),
        Index('idx_session_user_active', 'user_id', 'is_active'),
        Index('idx_session_expires', 'expires_at'),
    )
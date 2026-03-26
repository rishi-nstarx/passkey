# security.py
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
from fastapi import HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional, List
import secrets
import hashlib
import base64
import json
from webauthn import generate_registration_options, verify_registration_response
from webauthn import generate_authentication_options, verify_authentication_response
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    ResidentKeyRequirement,
    PublicKeyCredentialDescriptor,
    AuthenticatorTransport
)

from config import settings
from database import get_db, redis_client
from models import User, Passkey, LoginAttempt, UserSession
import schemas

# Password context (for fallback or admin accounts)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# HTTP Bearer for token authentication
security = HTTPBearer()

class SecurityService:
    @staticmethod
    def generate_user_handle() -> str:
        """Generate a unique user handle for WebAuthn"""
        return secrets.token_urlsafe(32)
    
    @staticmethod
    def generate_challenge() -> str:
        """Generate a cryptographic challenge"""
        return secrets.token_urlsafe(32)
    
    @staticmethod
    def hash_credential_id(credential_id: str) -> str:
        """Hash credential ID for storage"""
        return hashlib.sha256(credential_id.encode()).hexdigest()
    
    @staticmethod
    def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
        """Create JWT access token"""
        to_encode = data.copy()
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
        
        to_encode.update({"exp": expire, "type": "access"})
        encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
        return encoded_jwt
    
    @staticmethod
    def create_refresh_token(data: dict) -> str:
        """Create refresh token"""
        to_encode = data.copy()
        expire = datetime.utcnow() + timedelta(minutes=settings.refresh_token_expire_minutes)
        to_encode.update({"exp": expire, "type": "refresh"})
        encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
        return encoded_jwt
    
    @staticmethod
    def verify_token(token: str, token_type: str = "access") -> Optional[dict]:
        """Verify and decode JWT token"""
        try:
            payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
            if payload.get("type") != token_type:
                return None
            return payload
        except JWTError:
            return None
    
    @staticmethod
    def check_rate_limit(key: str, limit: int = 60, window: int = 60) -> bool:
        """Check rate limiting using Redis"""
        try:
            current = redis_client.get(key)
            if current is None:
                redis_client.setex(key, window, 1)
                return True
            elif int(current) < limit:
                redis_client.incr(key)
                return True
            return False
        except:
            return True  # Fail open if Redis is down
    
    @staticmethod
    def check_login_attempts(db: Session, ip_address: str, email: str) -> bool:
        """Check if too many failed login attempts"""
        # Check IP-based attempts
        recent_ip_attempts = db.query(LoginAttempt).filter(
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.success == False,
            LoginAttempt.attempted_at > datetime.utcnow() - timedelta(minutes=settings.lockout_duration_minutes)
        ).count()
        
        if recent_ip_attempts >= settings.max_login_attempts:
            return False
        
        # Check email-based attempts
        recent_email_attempts = db.query(LoginAttempt).filter(
            LoginAttempt.email_attempted == email,
            LoginAttempt.success == False,
            LoginAttempt.attempted_at > datetime.utcnow() - timedelta(minutes=settings.lockout_duration_minutes)
        ).count()
        
        if recent_email_attempts >= settings.max_login_attempts:
            return False
        
        return True

class WebAuthnService:
    @staticmethod
    def generate_registration_options_for_user(user_email: str, user_display_name: str, user_handle: str, existing_credentials: List[str] = None):
        """Generate WebAuthn registration options"""
        exclude_credentials = []
        if existing_credentials:
            exclude_credentials = [
                PublicKeyCredentialDescriptor(
                    type="public-key",
                    id=base64.urlsafe_b64decode(cred_id + '==')
                ) for cred_id in existing_credentials
            ]
        
        options = generate_registration_options(
            rp_id=settings.rp_id,
            rp_name=settings.rp_name,
            user_id=user_handle.encode('utf-8'),
            user_name=user_email,
            user_display_name=user_display_name,
            exclude_credentials=exclude_credentials,
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=None,  # Allow both platform and cross-platform
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
            attestation=AttestationConveyancePreference.NONE,
            supported_pub_key_algs=[
                COSEAlgorithmIdentifier.ECDSA_SHA_256,
                COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
                COSEAlgorithmIdentifier.ECDSA_SHA_512,
                COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_512,
            ],
        )
        
        return options
    
    @staticmethod
    def generate_authentication_options_for_user(credential_ids: List[str] = None):
        """Generate WebAuthn authentication options"""
        allow_credentials = []
        if credential_ids:
            allow_credentials = [
                PublicKeyCredentialDescriptor(
                    type="public-key",
                    id=base64.urlsafe_b64decode(cred_id + '=='),
                    transports=[
                        AuthenticatorTransport.USB,
                        AuthenticatorTransport.NFC,
                        AuthenticatorTransport.BLE,
                        AuthenticatorTransport.INTERNAL,
                    ]
                ) for cred_id in credential_ids
            ]
        
        options = generate_authentication_options(
            rp_id=settings.rp_id,
            allow_credentials=allow_credentials,
            user_verification=UserVerificationRequirement.PREFERRED,
        )
        
        return options

# Authentication dependency
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
) -> User:
    """Get current authenticated user"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = SecurityService.verify_token(credentials.credentials)
        if payload is None:
            raise credentials_exception
        
        user_id: int = payload.get("sub")
        if user_id is None:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception
    
    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if user is None:
        raise credentials_exception
    
    return user

# Rate limiting dependency
async def rate_limit_check(request: Request):
    """Rate limiting middleware"""
    client_ip = request.client.host
    key = f"rate_limit:{client_ip}"
    
    if not SecurityService.check_rate_limit(key, settings.rate_limit_per_minute, 60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests"
        )
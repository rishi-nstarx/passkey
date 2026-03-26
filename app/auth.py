# auth.py - Authentication Routes
from fastapi import APIRouter, Depends, HTTPException, status, Request, BackgroundTasks
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import json
import base64
from webauthn import verify_registration_response, verify_authentication_response
from webauthn.helpers.structs import RegistrationCredential, AuthenticationCredential
from webauthn.helpers.exceptions import InvalidRegistrationResponse, InvalidAuthenticationResponse

from database import get_db, redis_client
from security import SecurityService, WebAuthnService, get_current_user, rate_limit_check
from models import User, Passkey, LoginAttempt, UserSession
import schemas
from config import settings

router = APIRouter(prefix="/auth", tags=["authentication"])

@router.post("/register/begin", response_model=schemas.RegistrationOptionsResponse)
async def begin_registration(
    request: schemas.UserRegistrationRequest,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Begin passkey registration process"""
    
    # Check if user already exists
    existing_user = db.query(User).filter(User.email == request.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists"
        )
    
    # Check username availability
    existing_username = db.query(User).filter(User.username == request.username).first()
    if existing_username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already taken"
        )
    
    # Generate user handle
    user_handle = SecurityService.generate_user_handle()
    
    # Generate WebAuthn registration options
    options = WebAuthnService.generate_registration_options_for_user(
        user_email=request.email,
        user_display_name=request.display_name,
        user_handle=user_handle
    )
    
    # Store challenge and user data temporarily in Redis
    challenge_data = {
        "challenge": options.challenge,
        "user_handle": user_handle,
        "email": request.email,
        "username": request.username,
        "display_name": request.display_name,
        "expires": (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    }
    
    redis_client.setex(
        f"registration_challenge:{options.challenge}",
        300,  # 5 minutes
        json.dumps(challenge_data)
    )
    
    return schemas.RegistrationOptionsResponse(
        options=options.dict(),
        challenge=options.challenge
    )

@router.post("/register/complete", response_model=schemas.AuthenticationResponse)
async def complete_registration(
    request: schemas.PasskeyRegistrationRequest,
    request_obj: Request,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Complete passkey registration"""
    
    # Get challenge data from Redis
    credential_response = request.credential
    challenge = credential_response.get("response", {}).get("clientDataJSON", "")
    
    try:
        client_data = json.loads(base64.urlsafe_b64decode(challenge + '==').decode('utf-8'))
        stored_challenge = client_data.get("challenge", "")
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid credential response"
        )
    
    challenge_key = f"registration_challenge:{stored_challenge}"
    challenge_data = redis_client.get(challenge_key)
    
    if not challenge_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired registration challenge"
        )
    
    challenge_info = json.loads(challenge_data)
    
    # Verify the registration response
    try:
        verification = verify_registration_response(
            credential=RegistrationCredential.parse_obj(credential_response),
            expected_challenge=stored_challenge.encode('utf-8'),
            expected_origin=settings.rp_origin,
            expected_rp_id=settings.rp_id,
        )
    except InvalidRegistrationResponse as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Registration verification failed: {str(e)}"
        )
    
    if not verification.verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Registration verification failed"
        )
    
    # Create user
    user = User(
        email=challenge_info["email"],
        username=challenge_info["username"],
        display_name=challenge_info["display_name"],
        user_handle=challenge_info["user_handle"],
        is_verified=True  # Since they completed WebAuthn registration
    )
    
    db.add(user)
    db.flush()  # Get user ID
    
    # Extract passkey information
    credential_id = base64.urlsafe_b64encode(verification.credential_id).decode('utf-8').rstrip('=')
    public_key = base64.urlsafe_b64encode(verification.credential_public_key).decode('utf-8')
    
    # Determine if it's a device-bound or synced passkey
    is_device_bound = verification.credential_device_type == "single_device"
    is_synced = not is_device_bound
    
    # Create passkey
    passkey = Passkey(
        user_id=user.id,
        credential_id=credential_id,
        public_key=public_key,
        sign_count=verification.sign_count,
        transports=credential_response.get("response", {}).get("transports", []),
        name=request.passkey_name,
        device_type="platform" if is_device_bound else "cross-platform",
        is_device_bound=is_device_bound,
        is_synced=is_synced,
        backup_eligible=verification.credential_backup_eligible,
        backup_state=verification.credential_backup_state,
    )
    
    db.add(passkey)
    
    # Log successful registration
    login_attempt = LoginAttempt(
        user_id=user.id,
        ip_address=request_obj.client.host,
        user_agent=request_obj.headers.get("user-agent"),
        email_attempted=user.email,
        success=True,
        passkey_used=credential_id
    )
    db.add(login_attempt)
    
    # Update user last login
    user.last_login = datetime.utcnow()
    
    db.commit()
    
    # Clean up challenge
    redis_client.delete(challenge_key)
    
    # Create tokens and session
    access_token = SecurityService.create_access_token({"sub": user.id})
    refresh_token = SecurityService.create_refresh_token({"sub": user.id})
    
    # Create user session
    session = UserSession(
        user_id=user.id,
        session_id=SecurityService.generate_user_handle(),
        refresh_token=refresh_token,
        ip_address=request_obj.client.host,
        user_agent=request_obj.headers.get("user-agent"),
        expires_at=datetime.utcnow() + timedelta(minutes=settings.refresh_token_expire_minutes)
    )
    db.add(session)
    db.commit()
    
    # Prepare response
    user_info = schemas.UserInfo(
        id=user.id,
        email=user.email,
        username=user.username,
        display_name=user.display_name,
        is_verified=user.is_verified,
        created_at=user.created_at,
        last_login=user.last_login,
        passkeys=[
            schemas.PasskeyInfo(
                id=passkey.id,
                name=passkey.name,
                device_type=passkey.device_type,
                is_device_bound=passkey.is_device_bound,
                is_synced=passkey.is_synced,
                transports=passkey.transports,
                last_used=passkey.last_used,
                usage_count=passkey.usage_count,
                created_at=passkey.created_at
            )
        ]
    )
    
    return schemas.AuthenticationResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_info
    )

@router.post("/login/begin", response_model=schemas.AuthenticationOptionsResponse)
async def begin_authentication(
    request: schemas.AuthenticationOptionsRequest,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Begin passkey authentication process"""
    
    credential_ids = []
    
    if request.email:
        # Email-based authentication
        user = db.query(User).filter(
            User.email == request.email,
            User.is_active == True
        ).first()
        
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )
        
        if user.is_locked:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is locked"
            )
        
        # Get user's passkeys
        passkeys = db.query(Passkey).filter(Passkey.user_id == user.id).all()
        credential_ids = [passkey.credential_id for passkey in passkeys]
    
    # Generate authentication options (works for both usernameless and email-based)
    options = WebAuthnService.generate_authentication_options_for_user(credential_ids)
    
    # Store challenge temporarily
    challenge_data = {
        "challenge": options.challenge,
        "email": request.email,
        "expires": (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    }
    
    redis_client.setex(
        f"auth_challenge:{options.challenge}",
        300,  # 5 minutes
        json.dumps(challenge_data)
    )
    
    return schemas.AuthenticationOptionsResponse(
        options=options.dict(),
        challenge=options.challenge
    )

@router.post("/login/complete", response_model=schemas.AuthenticationResponse)
async def complete_authentication(
    request: schemas.PasskeyAuthenticationRequest,
    request_obj: Request,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Complete passkey authentication"""
    
    # Extract challenge from credential response
    credential_response = request.credential
    client_data_json = credential_response.get("response", {}).get("clientDataJSON", "")
    
    try:
        client_data = json.loads(base64.urlsafe_b64decode(client_data_json + '==').decode('utf-8'))
        stored_challenge = client_data.get("challenge", "")
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid credential response"
        )
    
    # Get challenge data from Redis
    challenge_key = f"auth_challenge:{stored_challenge}"
    challenge_data = redis_client.get(challenge_key)
    
    if not challenge_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired authentication challenge"
        )
    
    challenge_info = json.loads(challenge_data)
    
    # Find the passkey by credential ID
    credential_id = base64.urlsafe_b64encode(
        base64.urlsafe_b64decode(credential_response.get("id", "") + '==')
    ).decode('utf-8').rstrip('=')
    
    passkey = db.query(Passkey).filter(Passkey.credential_id == credential_id).first()
    if not passkey:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey not found"
        )
    
    user = db.query(User).filter(User.id == passkey.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found or inactive"
        )
    
    # Check rate limiting
    if not SecurityService.check_login_attempts(db, request_obj.client.host, user.email):
        # Log failed attempt
        login_attempt = LoginAttempt(
            user_id=user.id,
            ip_address=request_obj.client.host,
            user_agent=request_obj.headers.get("user-agent"),
            email_attempted=user.email,
            success=False,
            failure_reason="Too many failed attempts"
        )
        db.add(login_attempt)
        db.commit()
        
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Too many failed login attempts. Please try again later."
        )
    
    # Verify the authentication response
    try:
        public_key_bytes = base64.urlsafe_b64decode(passkey.public_key + '==')
        
        verification = verify_authentication_response(
            credential=AuthenticationCredential.parse_obj(credential_response),
            expected_challenge=stored_challenge.encode('utf-8'),
            expected_origin=settings.rp_origin,
            expected_rp_id=settings.rp_id,
            credential_public_key=public_key_bytes,
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=False  # Allow both UV and non-UV
        )
    except InvalidAuthenticationResponse as e:
        # Log failed attempt
        login_attempt = LoginAttempt(
            user_id=user.id,
            ip_address=request_obj.client.host,
            user_agent=request_obj.headers.get("user-agent"),
            email_attempted=user.email,
            success=False,
            failure_reason=f"Authentication verification failed: {str(e)}"
        )
        db.add(login_attempt)
        db.commit()
        
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication verification failed"
        )
    
    if not verification.verified:
        # Log failed attempt
        login_attempt = LoginAttempt(
            user_id=user.id,
            ip_address=request_obj.client.host,
            user_agent=request_obj.headers.get("user-agent"),
            email_attempted=user.email,
            success=False,
            failure_reason="Authentication verification failed"
        )
        db.add(login_attempt)
        db.commit()
        
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication verification failed"
        )
    
    # Update passkey usage
    passkey.sign_count = verification.new_sign_count
    passkey.last_used = datetime.utcnow()
    passkey.usage_count += 1
    
    # Update user last login
    user.last_login = datetime.utcnow()
    
    # Log successful login
    login_attempt = LoginAttempt(
        user_id=user.id,
        ip_address=request_obj.client.host,
        user_agent=request_obj.headers.get("user-agent"),
        email_attempted=user.email,
        success=True,
        passkey_used=credential_id
    )
    db.add(login_attempt)
    
    db.commit()
    
    # Clean up challenge
    redis_client.delete(challenge_key)
    
    # Create tokens and session
    access_token = SecurityService.create_access_token({"sub": user.id})
    refresh_token = SecurityService.create_refresh_token({"sub": user.id})
    
    # Create user session
    session = UserSession(
        user_id=user.id,
        session_id=SecurityService.generate_user_handle(),
        refresh_token=refresh_token,
        ip_address=request_obj.client.host,
        user_agent=request_obj.headers.get("user-agent"),
        expires_at=datetime.utcnow() + timedelta(minutes=settings.refresh_token_expire_minutes)
    )
    db.add(session)
    db.commit()
    
    # Get all user passkeys for response
    all_passkeys = db.query(Passkey).filter(Passkey.user_id == user.id).all()
    passkey_info = [
        schemas.PasskeyInfo(
            id=pk.id,
            name=pk.name,
            device_type=pk.device_type,
            is_device_bound=pk.is_device_bound,
            is_synced=pk.is_synced,
            transports=pk.transports,
            last_used=pk.last_used,
            usage_count=pk.usage_count,
            created_at=pk.created_at
        ) for pk in all_passkeys
    ]
    
    user_info = schemas.UserInfo(
        id=user.id,
        email=user.email,
        username=user.username,
        display_name=user.display_name,
        is_verified=user.is_verified,
        created_at=user.created_at,
        last_login=user.last_login,
        passkeys=passkey_info
    )
    
    return schemas.AuthenticationResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_info
    )

@router.post("/refresh", response_model=schemas.AuthenticationResponse)
async def refresh_token(
    request: schemas.TokenRefreshRequest,
    request_obj: Request,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Refresh access token using refresh token"""
    
    # Verify refresh token
    payload = SecurityService.verify_token(request.refresh_token, "refresh")
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Check if session exists and is valid
    session = db.query(UserSession).filter(
        UserSession.user_id == user_id,
        UserSession.refresh_token == request.refresh_token,
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).first()
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )
    
    # Get user
    user = db.query(User).filter(
        User.id == user_id,
        User.is_active == True
    ).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Create new tokens
    access_token = SecurityService.create_access_token({"sub": user.id})
    new_refresh_token = SecurityService.create_refresh_token({"sub": user.id})
    
    # Update session
    session.refresh_token = new_refresh_token
    session.last_accessed = datetime.utcnow()
    session.expires_at = datetime.utcnow() + timedelta(minutes=settings.refresh_token_expire_minutes)
    
    db.commit()
    
    # Get user passkeys
    passkeys = db.query(Passkey).filter(Passkey.user_id == user.id).all()
    passkey_info = [
        schemas.PasskeyInfo(
            id=pk.id,
            name=pk.name,
            device_type=pk.device_type,
            is_device_bound=pk.is_device_bound,
            is_synced=pk.is_synced,
            transports=pk.transports,
            last_used=pk.last_used,
            usage_count=pk.usage_count,
            created_at=pk.created_at
        ) for pk in passkeys
    ]
    
    user_info = schemas.UserInfo(
        id=user.id,
        email=user.email,
        username=user.username,
        display_name=user.display_name,
        is_verified=user.is_verified,
        created_at=user.created_at,
        last_login=user.last_login,
        passkeys=passkey_info
    )
    
    return schemas.AuthenticationResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_info
    )

@router.post("/logout")
async def logout(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Logout user and invalidate session"""
    
    # Deactivate all user sessions
    db.query(UserSession).filter(
        UserSession.user_id == current_user.id,
        UserSession.is_active == True
    ).update({"is_active": False})
    
    db.commit()
    
    return {"message": "Successfully logged out"}

@router.post("/logout-all")
async def logout_all_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Logout from all devices"""
    
    # Deactivate all user sessions
    db.query(UserSession).filter(
        UserSession.user_id == current_user.id
    ).update({"is_active": False})
    
    db.commit()
    
    return {"message": "Successfully logged out from all devices"}
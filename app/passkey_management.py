# passkey_management.py - Passkey Management Routes
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List
from security import get_current_user, rate_limit_check, WebAuthnService
from database import get_db, redis_client
from models import User, Passkey
import schemas
import json
import base64
from datetime import datetime, timedelta
from config import settings
from webauthn import verify_registration_response
from webauthn.helpers.structs import RegistrationCredential
from webauthn.helpers.exceptions import InvalidRegistrationResponse


router = APIRouter(prefix="/passkeys", tags=["passkey-management"])

@router.get("/", response_model=List[schemas.PasskeyInfo])
async def list_passkeys(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List all user's passkeys"""
    
    passkeys = db.query(Passkey).filter(Passkey.user_id == current_user.id).all()
    
    return [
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

@router.post("/add/begin", response_model=schemas.RegistrationOptionsResponse)
async def begin_add_passkey(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Begin adding a new passkey to existing account"""
    
    # Get existing passkeys
    existing_passkeys = db.query(Passkey).filter(Passkey.user_id == current_user.id).all()
    existing_credential_ids = [pk.credential_id for pk in existing_passkeys]
    
    # Generate registration options
    options = WebAuthnService.generate_registration_options_for_user(
        user_email=current_user.email,
        user_display_name=current_user.display_name,
        user_handle=current_user.user_handle,
        existing_credentials=existing_credential_ids
    )
    
    # Store challenge temporarily
    challenge_data = {
        "challenge": options.challenge,
        "user_id": current_user.id,
        "action": "add_passkey",
        "expires": (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    }
    
    redis_client.setex(
        f"add_passkey_challenge:{options.challenge}",
        300,  # 5 minutes
        json.dumps(challenge_data)
    )
    
    return schemas.RegistrationOptionsResponse(
        options=options.dict(),
        challenge=options.challenge
    )

@router.post("/add/complete")
async def complete_add_passkey(
    request: schemas.PasskeyRegistrationRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_check)
):
    """Complete adding a new passkey"""
    
    # Extract challenge from credential response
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
    
    # Get challenge data from Redis
    challenge_key = f"add_passkey_challenge:{stored_challenge}"
    challenge_data = redis_client.get(challenge_key)
    
    if not challenge_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired challenge"
        )
    
    challenge_info = json.loads(challenge_data)
    
    # Verify user matches
    if challenge_info["user_id"] != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid challenge for this user"
        )
    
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
    
    # Extract passkey information
    credential_id = base64.urlsafe_b64encode(verification.credential_id).decode('utf-8').rstrip('=')
    public_key = base64.urlsafe_b64encode(verification.credential_public_key).decode('utf-8')
    
    # Check if passkey already exists
    existing_passkey = db.query(Passkey).filter(Passkey.credential_id == credential_id).first()
    if existing_passkey:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This passkey is already registered"
        )
    
    # Determine passkey type
    is_device_bound = verification.credential_device_type == "single_device"
    is_synced = not is_device_bound
    
    # Create new passkey
    passkey = Passkey(
        user_id=current_user.id,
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
    db.commit()
    
    # Clean up challenge
    redis_client.delete(challenge_key)
    
    return {"message": "Passkey added successfully", "passkey_id": passkey.id}

@router.put("/{passkey_id}")
async def update_passkey(
    passkey_id: int,
    request: schemas.PasskeyUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update passkey name"""
    
    passkey = db.query(Passkey).filter(
        Passkey.id == passkey_id,
        Passkey.user_id == current_user.id
    ).first()
    
    if not passkey:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey not found"
        )
    
    passkey.name = request.name
    db.commit()
    
    return {"message": "Passkey updated successfully"}

@router.delete("/{passkey_id}")
async def delete_passkey(
    passkey_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a passkey"""
    
    # Check if user has multiple passkeys
    passkey_count = db.query(Passkey).filter(Passkey.user_id == current_user.id).count()
    
    if passkey_count <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the last passkey. Add another passkey first."
        )
    
    passkey = db.query(Passkey).filter(
        Passkey.id == passkey_id,
        Passkey.user_id == current_user.id
    ).first()
    
    if not passkey:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey not found"
        )
    
    db.delete(passkey)
    db.commit()
    
    return {"message": "Passkey deleted successfully"}
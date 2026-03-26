# user_management.py - User Management Routes
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from security import get_current_user
from database import get_db, redis_client
from models import User, Passkey, UserSession, LoginAttempt
import schemas
from datetime import datetime


router = APIRouter(prefix="/users", tags=["user-management"])

@router.get("/me", response_model=schemas.UserInfo)
async def get_current_user_info(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get current user information"""
    
    passkeys = db.query(Passkey).filter(Passkey.user_id == current_user.id).all()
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
    
    return schemas.UserInfo(
        id=current_user.id,
        email=current_user.email,
        username=current_user.username,
        display_name=current_user.display_name,
        is_verified=current_user.is_verified,
        created_at=current_user.created_at,
        last_login=current_user.last_login,
        passkeys=passkey_info
    )

@router.get("/sessions")
async def get_active_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get active sessions"""
    
    sessions = db.query(UserSession).filter(
        UserSession.user_id == current_user.id,
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).all()
    
    return [
        {
            "id": session.id,
            "ip_address": session.ip_address,
            "user_agent": session.user_agent,
            "created_at": session.created_at,
            "last_accessed": session.last_accessed,
            "expires_at": session.expires_at
        } for session in sessions
    ]

@router.delete("/sessions/{session_id}")
async def terminate_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Terminate a specific session"""
    
    session = db.query(UserSession).filter(
        UserSession.id == session_id,
        UserSession.user_id == current_user.id
    ).first()
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    session.is_active = False
    db.commit()
    
    return {"message": "Session terminated successfully"}

@router.get("/login-history")
async def get_login_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    limit: int = 50
):
    """Get login history"""
    
    attempts = db.query(LoginAttempt).filter(
        LoginAttempt.user_id == current_user.id
    ).order_by(LoginAttempt.attempted_at.desc()).limit(limit).all()
    
    return [
        {
            "id": attempt.id,
            "ip_address": attempt.ip_address,
            "success": attempt.success,
            "failure_reason": attempt.failure_reason,
            "passkey_used": attempt.passkey_used,
            "attempted_at": attempt.attempted_at
        } for attempt in attempts
    ]
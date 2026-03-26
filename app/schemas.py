# schemas.py
from pydantic import BaseModel, EmailStr, Field, validator
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum

class PasskeyTransport(str, Enum):
    USB = "usb"
    NFC = "nfc"
    BLE = "ble"
    INTERNAL = "internal"

# Registration schemas
class UserRegistrationRequest(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50)
    display_name: str = Field(..., min_length=1, max_length=255)

class RegistrationOptionsResponse(BaseModel):
    options: Dict[str, Any]
    challenge: str

class PasskeyRegistrationRequest(BaseModel):
    email: EmailStr
    credential: Dict[str, Any]  # WebAuthn credential response
    passkey_name: str = Field(..., min_length=1, max_length=255)

# Authentication schemas
class AuthenticationOptionsRequest(BaseModel):
    email: Optional[EmailStr] = None  # For usernameless flow

class AuthenticationOptionsResponse(BaseModel):
    options: Dict[str, Any]
    challenge: str

class PasskeyAuthenticationRequest(BaseModel):
    credential: Dict[str, Any]  # WebAuthn assertion response
    email: Optional[EmailStr] = None

# Response schemas
class PasskeyInfo(BaseModel):
    id: int
    name: str
    device_type: Optional[str]
    is_device_bound: bool
    is_synced: bool
    transports: Optional[List[str]]
    last_used: Optional[datetime]
    usage_count: int
    created_at: datetime

class UserInfo(BaseModel):
    id: int
    email: str
    username: str
    display_name: str
    is_verified: bool
    created_at: datetime
    last_login: Optional[datetime]
    passkeys: List[PasskeyInfo]

class AuthenticationResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserInfo

class TokenRefreshRequest(BaseModel):
    refresh_token: str

# Passkey management
class PasskeyUpdateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)

class PasskeyDeleteRequest(BaseModel):
    passkey_id: int
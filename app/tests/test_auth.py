# tests/test_auth.py - Test Suite
"""
Test suite for passkey authentication system.
Run with: pytest tests/
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import json
import base64
from unittest.mock import patch, MagicMock

from main import app
from database import get_db
from models import Base
from config import settings

# Test database setup
SQLALCHEMY_DATABASE_URL = "sqlite:///./test.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)

class TestPasskeyAuth:
    
    def test_health_check(self):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "healthy"
    
    def test_register_begin_success(self):
        response = client.post("/api/auth/register/begin", json={
            "email": "test@example.com",
            "username": "testuser",
            "display_name": "Test User"
        })
        assert response.status_code == 200
        data = response.json()
        assert "options" in data
        assert "challenge" in data
    
    def test_register_begin_duplicate_email(self):
        # First registration
        client.post("/api/auth/register/begin", json={
            "email": "test@example.com",
            "username": "testuser",
            "display_name": "Test User"
        })
        
        # Try to register with same email
        response = client.post("/api/auth/register/begin", json={
            "email": "test@example.com",
            "username": "testuser2",
            "display_name": "Test User 2"
        })
        assert response.status_code == 400
        assert "already exists" in response.json()["detail"]
    
    @patch('webauthn.verify_registration_response')
    def test_register_complete_success(self, mock_verify):
        # Mock successful verification
        mock_verification = MagicMock()
        mock_verification.verified = True
        mock_verification.credential_id = b'test_credential_id'
        mock_verification.credential_public_key = b'test_public_key'
        mock_verification.sign_count = 0
        mock_verification.credential_device_type = "single_device"
        mock_verification.credential_backup_eligible = True
        mock_verification.credential_backup_state = False
        mock_verify.return_value = mock_verification
        
        # Begin registration first
        begin_response = client.post("/api/auth/register/begin", json={
            "email": "test@example.com",
            "username": "testuser",
            "display_name": "Test User"
        })
        challenge = begin_response.json()["challenge"]
        
        # Mock credential response
        mock_credential = {
            "id": "test_credential_id",
            "type": "public-key",
            "rawId": [116, 101, 115, 116],
            "response": {
                "clientDataJSON": base64.b64encode(json.dumps({
                    "type": "webauthn.create",
                    "challenge": challenge,
                    "origin": settings.rp_origin
                }).encode()).decode(),
                "attestationObject": "test_attestation",
                "transports": ["usb", "nfc"]
            }
        }
        
        response = client.post("/api/auth/register/complete", json={
            "email": "test@example.com",
            "passkey_name": "My Test Passkey",
            "credential": mock_credential
        })
        
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["user"]["email"] == "test@example.com"
    
    def test_login_begin_success(self):
        response = client.post("/api/auth/login/begin", json={
            "email": "test@example.com"
        })
        # Will return 404 if user doesn't exist, which is expected for clean test
        assert response.status_code in [200, 404]
    
    def test_login_begin_usernameless(self):
        response = client.post("/api/auth/login/begin", json={})
        assert response.status_code == 200
        data = response.json()
        assert "options" in data
        assert "challenge" in data

# Run tests with: pytest tests/test_auth.py -v
"""
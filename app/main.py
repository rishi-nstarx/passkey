# main.py - FastAPI Application
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
import uvicorn
import os

# Import routers
from auth import router as auth_router
from passkey_management import router as passkey_router
from user_management import router as user_router
from database import engine
from models import Base
from config import settings

# Create tables
Base.metadata.create_all(bind=engine)

# Create FastAPI app
app = FastAPI(
    title="Passkey Authentication API",
    description="Complete passkey authentication system with device-bound and synced passkey support",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

# # Add security middleware
# app.add_middleware(
#     TrustedHostMiddleware,
#     allowed_hosts=["localhost", "127.0.0.1", settings.rp_id]
# )

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.rp_origin, "http://localhost:3000", "https://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(auth_router, prefix="/api")
app.include_router(passkey_router, prefix="/api")
app.include_router(user_router, prefix="/api")

# Health check
@app.get("/health")
async def health_check():
    return {"status": "healthy", "version": "1.0.0"}

# Serve demo frontend (optional)
if os.path.exists("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/", response_class=HTMLResponse)
async def demo_page():
    """Serve demo page"""
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Passkey Authentication Demo</title>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; }
            .container { max-width: 600px; margin: 0 auto; }
            .section { margin: 20px 0; padding: 20px; border: 1px solid #ddd; border-radius: 5px; }
            button { padding: 10px 20px; margin: 5px; cursor: pointer; }
            input { padding: 8px; margin: 5px; width: 200px; }
            .success { color: green; }
            .error { color: red; }
            .info { color: blue; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Passkey Authentication Demo</h1>
            
            <div class="section">
                <h3>Register New User</h3>
                <input type="email" id="register-email" placeholder="Email">
                <input type="text" id="register-username" placeholder="Username">
                <input type="text" id="register-display-name" placeholder="Display Name">
                <input type="text" id="register-passkey-name" placeholder="Passkey Name">
                <br>
                <button onclick="register()">Register with Passkey</button>
            </div>
            
            <div class="section">
                <h3>Login</h3>
                <input type="email" id="login-email" placeholder="Email (optional for usernameless)">
                <br>
                <button onclick="login()">Login with Passkey</button>
            </div>
            
            <div class="section">
                <h3>User Info</h3>
                <button onclick="getUserInfo()">Get My Info</button>
                <div id="user-info"></div>
            </div>
            
            <div class="section">
                <h3>Add New Passkey</h3>
                <input type="text" id="new-passkey-name" placeholder="New Passkey Name">
                <br>
                <button onclick="addPasskey()">Add Passkey</button>
            </div>
            
            <div id="messages"></div>
        </div>

        <script>
            let accessToken = localStorage.getItem('accessToken');
            let refreshToken = localStorage.getItem('refreshToken');
            
            function showMessage(message, type = 'info') {
                const div = document.createElement('div');
                div.className = type;
                div.textContent = message;
                document.getElementById('messages').appendChild(div);
                setTimeout(() => div.remove(), 5000);
            }
            
            async function apiCall(endpoint, options = {}) {
                const response = await fetch(`/api${endpoint}`, {
                    headers: {
                        'Content-Type': 'application/json',
                        ...(accessToken && { 'Authorization': `Bearer ${accessToken}` }),
                        ...options.headers
                    },
                    ...options
                });
                
                if (response.status === 401 && refreshToken) {
                    // Try to refresh token
                    const refreshResponse = await fetch('/api/auth/refresh', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ refresh_token: refreshToken })
                    });
                    
                    if (refreshResponse.ok) {
                        const data = await refreshResponse.json();
                        accessToken = data.access_token;
                        refreshToken = data.refresh_token;
                        localStorage.setItem('accessToken', accessToken);
                        localStorage.setItem('refreshToken', refreshToken);
                        
                        // Retry original request
                        return fetch(`/api${endpoint}`, {
                            headers: {
                                'Content-Type': 'application/json',
                                'Authorization': `Bearer ${accessToken}`,
                                ...options.headers
                            },
                            ...options
                        });
                    }
                }
                
                return response;
            }
            
            async function register() {
                try {
                    const email = document.getElementById('register-email').value;
                    const username = document.getElementById('register-username').value;
                    const displayName = document.getElementById('register-display-name').value;
                    const passkeyName = document.getElementById('register-passkey-name').value;
                    
                    if (!email || !username || !displayName || !passkeyName) {
                        showMessage('Please fill all fields', 'error');
                        return;
                    }
                    
                    // Begin registration
                    const beginResponse = await apiCall('/auth/register/begin', {
                        method: 'POST',
                        body: JSON.stringify({
                            email: email,
                            username: username,
                            display_name: displayName
                        })
                    });
                    
                    if (!beginResponse.ok) {
                        const error = await beginResponse.json();
                        showMessage(error.detail || 'Registration failed', 'error');
                        return;
                    }
                    
                    const beginData = await beginResponse.json();
                    
                    // Create credential
                    const credential = await navigator.credentials.create({
                        publicKey: beginData.options
                    });
                    
                    if (!credential) {
                        showMessage('Credential creation cancelled', 'error');
                        return;
                    }
                    
                    // Complete registration
                    const completeResponse = await apiCall('/auth/register/complete', {
                        method: 'POST',
                        body: JSON.stringify({
                            email: email,
                            passkey_name: passkeyName,
                            credential: {
                                id: credential.id,
                                type: credential.type,
                                rawId: Array.from(new Uint8Array(credential.rawId)),
                                response: {
                                    clientDataJSON: Array.from(new Uint8Array(credential.response.clientDataJSON)),
                                    attestationObject: Array.from(new Uint8Array(credential.response.attestationObject)),
                                    transports: credential.response.getTransports ? credential.response.getTransports() : []
                                }
                            }
                        })
                    });
                    
                    if (completeResponse.ok) {
                        const data = await completeResponse.json();
                        accessToken = data.access_token;
                        refreshToken = data.refresh_token;
                        localStorage.setItem('accessToken', accessToken);
                        localStorage.setItem('refreshToken', refreshToken);
                        showMessage('Registration successful!', 'success');
                    } else {
                        const error = await completeResponse.json();
                        showMessage(error.detail || 'Registration completion failed', 'error');
                    }
                } catch (error) {
                    showMessage('Registration error: ' + error.message, 'error');
                }
            }
            
            async function login() {
                try {
                    const email = document.getElementById('login-email').value;
                    
                    // Begin authentication
                    const beginResponse = await apiCall('/auth/login/begin', {
                        method: 'POST',
                        body: JSON.stringify({
                            email: email || null
                        })
                    });
                    
                    if (!beginResponse.ok) {
                        const error = await beginResponse.json();
                        showMessage(error.detail || 'Authentication failed', 'error');
                        return;
                    }
                    
                    const beginData = await beginResponse.json();
                    
                    // Get credential
                    const credential = await navigator.credentials.get({
                        publicKey: beginData.options
                    });
                    
                    if (!credential) {
                        showMessage('Authentication cancelled', 'error');
                        return;
                    }
                    
                    // Complete authentication
                    const completeResponse = await apiCall('/auth/login/complete', {
                        method: 'POST',
                        body: JSON.stringify({
                            email: email || null,
                            credential: {
                                id: credential.id,
                                type: credential.type,
                                rawId: Array.from(new Uint8Array(credential.rawId)),
                                response: {
                                    clientDataJSON: Array.from(new Uint8Array(credential.response.clientDataJSON)),
                                    authenticatorData: Array.from(new Uint8Array(credential.response.authenticatorData)),
                                    signature: Array.from(new Uint8Array(credential.response.signature)),
                                    userHandle: credential.response.userHandle ? Array.from(new Uint8Array(credential.response.userHandle)) : null
                                }
                            }
                        })
                    });
                    
                    if (completeResponse.ok) {
                        const data = await completeResponse.json();
                        accessToken = data.access_token;
                        refreshToken = data.refresh_token;
                        localStorage.setItem('accessToken', accessToken);
                        localStorage.setItem('refreshToken', refreshToken);
                        showMessage('Login successful!', 'success');
                        showUserInfo(data.user);
                    } else {
                        const error = await completeResponse.json();
                        showMessage(error.detail || 'Login failed', 'error');
                    }
                } catch (error) {
                    showMessage('Login error: ' + error.message, 'error');
                }
            }
            
            async function getUserInfo() {
                try {
                    const response = await apiCall('/users/me');
                    
                    if (response.ok) {
                        const data = await response.json();
                        showUserInfo(data);
                    } else {
                        showMessage('Failed to get user info', 'error');
                    }
                } catch (error) {
                    showMessage('Error: ' + error.message, 'error');
                }
            }
            
            function showUserInfo(user) {
                const userInfoDiv = document.getElementById('user-info');
                userInfoDiv.innerHTML = `
                    <h4>User Information</h4>
                    <p><strong>Email:</strong> ${user.email}</p>
                    <p><strong>Username:</strong> ${user.username}</p>
                    <p><strong>Display Name:</strong> ${user.display_name}</p>
                    <p><strong>Verified:</strong> ${user.is_verified}</p>
                    <p><strong>Last Login:</strong> ${user.last_login || 'Never'}</p>
                    <h5>Passkeys (${user.passkeys.length})</h5>
                    <ul>
                        ${user.passkeys.map(pk => `
                            <li>
                                <strong>${pk.name}</strong> 
                                (${pk.device_type}, ${pk.is_device_bound ? 'Device-bound' : 'Synced'})
                                - Used: ${pk.usage_count} times
                                ${pk.last_used ? `, Last: ${new Date(pk.last_used).toLocaleString()}` : ''}
                            </li>
                        `).join('')}
                    </ul>
                `;
            }
            
            async function addPasskey() {
                try {
                    const passkeyName = document.getElementById('new-passkey-name').value;
                    
                    if (!passkeyName) {
                        showMessage('Please enter a passkey name', 'error');
                        return;
                    }
                    
                    // Begin add passkey
                    const beginResponse = await apiCall('/passkeys/add/begin', {
                        method: 'POST'
                    });
                    
                    if (!beginResponse.ok) {
                        const error = await beginResponse.json();
                        showMessage(error.detail || 'Failed to begin passkey addition', 'error');
                        return;
                    }
                    
                    const beginData = await beginResponse.json();
                    
                    // Create credential
                    const credential = await navigator.credentials.create({
                        publicKey: beginData.options
                    });
                    
                    if (!credential) {
                        showMessage('Passkey creation cancelled', 'error');
                        return;
                    }
                    
                    // Complete add passkey
                    const completeResponse = await apiCall('/passkeys/add/complete', {
                        method: 'POST',
                        body: JSON.stringify({
                            email: '', // Not needed for adding to existing account
                            passkey_name: passkeyName,
                            credential: {
                                id: credential.id,
                                type: credential.type,
                                rawId: Array.from(new Uint8Array(credential.rawId)),
                                response: {
                                    clientDataJSON: Array.from(new Uint8Array(credential.response.clientDataJSON)),
                                    attestationObject: Array.from(new Uint8Array(credential.response.attestationObject)),
                                    transports: credential.response.getTransports ? credential.response.getTransports() : []
                                }
                            }
                        })
                    });
                    
                    if (completeResponse.ok) {
                        showMessage('Passkey added successfully!', 'success');
                        document.getElementById('new-passkey-name').value = '';
                        getUserInfo(); // Refresh user info
                    } else {
                        const error = await completeResponse.json();
                        showMessage(error.detail || 'Failed to add passkey', 'error');
                    }
                } catch (error) {
                    showMessage('Add passkey error: ' + error.message, 'error');
                }
            }
            
            // Check if user is already logged in
            if (accessToken) {
                getUserInfo();
            }
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
        ssl_keyfile=None,  # Add SSL cert paths for HTTPS
        ssl_certfile=None
    )
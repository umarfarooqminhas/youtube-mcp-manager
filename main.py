import os
import json
import sqlite3
from pathlib import Path
from urllib.parse import urlencode

from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from starlette.middleware.sessions import SessionMiddleware
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.credentials import Credentials

APP_NAME = "YouTube MCP Manager"
DB_PATH = os.getenv("DB_PATH", "/data/tokens.db")
SCOPES = [
    "https://www.googleapis.com/auth/youtube.upload",
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/yt-analytics.readonly",
]

app = FastAPI(title=APP_NAME)
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ["SESSION_SECRET"],
    https_only=True,
    same_site="lax",
)

def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS channel_tokens (
            channel_id TEXT PRIMARY KEY,
            channel_title TEXT NOT NULL,
            google_email TEXT,
            encrypted_token BLOB NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    return conn

def cipher():
    return Fernet(os.environ["TOKEN_ENCRYPTION_KEY"].encode())

def oauth_client_config():
    return {
        "web": {
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [os.environ["GOOGLE_REDIRECT_URI"]],
        }
    }

def require_admin(request: Request):
    if not request.session.get("admin"):
        raise HTTPException(status_code=401, detail="Please sign in at /login first.")

@app.get("/")
def home(request: Request):
    if not request.session.get("admin"):
        return RedirectResponse("/login")
    return HTMLResponse("""
    <h2>YouTube MCP Manager</h2>
    <p>OAuth bridge is running.</p>
    <p><a href="/auth/google">Connect a YouTube channel</a></p>
    <p><a href="/channels">View connected channels</a></p>
    <p><a href="/logout">Sign out</a></p>
    """)

@app.get("/login")
def login_page():
    return HTMLResponse("""
    <h2>YouTube MCP Manager sign in</h2>
    <form method="post" action="/login">
      <input type="password" name="password" placeholder="Admin password" required />
      <button type="submit">Sign in</button>
    </form>
    """)

@app.post("/login")
async def login(request: Request):
    form = await request.form()
    supplied = str(form.get("password", ""))
    expected = os.environ.get("ADMIN_PASSWORD", "")
    if not expected or supplied != expected:
        raise HTTPException(status_code=401, detail="Incorrect admin password.")
    request.session["admin"] = True
    return RedirectResponse("/", status_code=303)

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login")

@app.get("/health")
def health():
    return {"status": "ok", "service": "youtube-mcp-manager"}


@app.get("/auth/google")
def auth_google(request: Request):
    require_admin(request)

    flow = Flow.from_client_config(
        oauth_client_config(),
        scopes=SCOPES,
        redirect_uri=os.environ["GOOGLE_REDIRECT_URI"],
    )

    authorization_url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent",
    )

    # Preserve both OAuth state and PKCE verifier across the redirect.
    request.session["oauth_state"] = state
    request.session["oauth_code_verifier"] = flow.code_verifier

    return RedirectResponse(authorization_url)


@app.get("/oauth2/callback")
def oauth_callback(request: Request, state: str, code: str = None, error: str = None):
    if error:
        raise HTTPException(
            status_code=400,
            detail=f"Google OAuth error: {error}"
        )

    expected_state = request.session.get("oauth_state")
    code_verifier = request.session.get("oauth_code_verifier")

    if not expected_state or state != expected_state:
        raise HTTPException(
            status_code=400,
            detail="Invalid OAuth state. Start again from /auth/google."
        )

    if not code:
        raise HTTPException(
            status_code=400,
            detail="Missing authorization code."
        )

    if not code_verifier:
        raise HTTPException(
            status_code=400,
            detail="Missing PKCE verifier. Restart Google authorisation."
        )

    # Recreate the OAuth flow with the original PKCE verifier.
    flow = Flow.from_client_config(
        oauth_client_config(),
        scopes=SCOPES,
        state=state,
        redirect_uri=os.environ["GOOGLE_REDIRECT_URI"],
        code_verifier=code_verifier,
    )

    flow.fetch_token(code=code)
    creds = flow.credentials

    youtube = build(
        "youtube",
        "v3",
        credentials=creds,
        cache_discovery=False
    )

    response = youtube.channels().list(
        part="snippet",
        mine=True
    ).execute()

    items = response.get("items", [])

    if not items:
        raise HTTPException(
            status_code=404,
            detail="No YouTube channel was found for this Google account."
        )

    conn = db()
    saved = []

    encrypted = cipher().encrypt(creds.to_json().encode())

    for item in items:
        channel_id = item["id"]
        title = item["snippet"]["title"]

        conn.execute("""
            INSERT INTO channel_tokens(
                channel_id,
                channel_title,
                google_email,
                encrypted_token
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(channel_id) DO UPDATE SET
                channel_title=excluded.channel_title,
                encrypted_token=excluded.encrypted_token
        """, (channel_id, title, None, encrypted))

        saved.append({
            "channel_id": channel_id,
            "title": title
        })

    conn.commit()
    conn.close()

    request.session.pop("oauth_state", None)
    request.session.pop("oauth_code_verifier", None)

    return JSONResponse({
        "message": "Google authorisation completed. Channel token stored encrypted.",
        "channels_connected": saved,
        "next_step": "Return to /channels to verify the connection."
    })

@app.get("/channels")
def channels(request: Request):
    require_admin(request)
    conn = db()
    rows = conn.execute(
        "SELECT channel_id, channel_title, created_at FROM channel_tokens ORDER BY created_at"
    ).fetchall()
    conn.close()
    return {"channels": [
        {"channel_id": r[0], "title": r[1], "connected_at": r[2]} for r in rows
    ]}

@app.get("/privacy")
def privacy():
    return {"notice": "This private utility stores OAuth tokens encrypted at rest for the channel owner. Do not expose this service publicly without adding access control."}

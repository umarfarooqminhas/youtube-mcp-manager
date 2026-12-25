import functools
import html
import os
import json
import sqlite3
import re
import math
import hmac
import secrets
import statistics
from pathlib import Path
from urllib.parse import urlencode, quote
from urllib.request import urlopen, Request as UrlRequest
from contextlib import asynccontextmanager

from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from starlette.middleware.sessions import SessionMiddleware
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload
from googleapiclient.errors import HttpError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.credentials import Credentials

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

APP_NAME = "YouTube MCP Manager"
DB_PATH = os.getenv("DB_PATH", "/data/tokens.db")

SCOPES = [
    "https://www.googleapis.com/auth/youtube.upload",
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/yt-analytics.readonly",
]

# Video upload storage (Railway persistent volume at /data)
UPLOAD_DIR = os.getenv("UPLOAD_DIR", "/data/uploads")
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_MB", "2048")) * 1024 * 1024
ALLOWED_VIDEO_EXT = {".mp4", ".mov", ".webm", ".avi", ".mkv", ".m4v"}
DEFAULT_CATEGORY_ID = "22"  # YouTube "People & Blogs"

# Thumbnail storage (Railway persistent volume at /data)
THUMBNAIL_DIR = os.getenv("THUMBNAIL_DIR", "/data/thumbnails")
ALLOWED_IMAGE_EXT = {".jpg", ".jpeg", ".png"}
MAX_THUMB_BYTES = 2 * 1024 * 1024  # YouTube custom thumbnail limit


# MCP server
class ToolServer(MCPServer):
    """MCPServer hides the text of any exception but ToolError, so pass ours through as one."""

    def tool(self, *args, **kwargs):
        register = super().tool(*args, **kwargs)

        def decorator(fn):
            @functools.wraps(fn)
            def run(*a, **kw):
                try:
                    return fn(*a, **kw)
                except HTTPException as exc:
                    raise ToolError(exc.detail) from exc

            register(run)
            return fn

        return decorator


mcp_server = ToolServer("YouTube MCP Manager")


@mcp_server.tool()
def test_connection() -> str:
    """Check that the YouTube MCP Manager is reachable."""
    return "Connection successful. YouTube MCP Manager is running."


# Railway hostname security
mcp_transport_security = TransportSecuritySettings(
    allowed_hosts=[
        "youtube-mcp-manager-api-production.up.railway.app",
        "youtube-mcp-manager-api-production.up.railway.app:*",
    ]
)

mcp_http_app = mcp_server.streamable_http_app(
    streamable_http_path="/",
    transport_security=mcp_transport_security,
    json_response=True,
)


# Require the dedicated MCP bearer token
class BearerTokenMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        authorization = headers.get(b"authorization", b"").decode(
            "utf-8", errors="ignore"
        )

        expected_token = os.environ.get("MCP_ACCESS_TOKEN", "")
        supplied_token = (
            authorization[7:]
            if authorization.startswith("Bearer ")
            else ""
        )

        if not expected_token or not hmac.compare_digest(
            supplied_token, expected_token
        ):
            body = b'{"detail":"Unauthorized"}'
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            })
            await send({
                "type": "http.response.body",
                "body": body,
            })
            return

        await self.app(scope, receive, send)


# Start MCP session manager with the main FastAPI application
@asynccontextmanager
async def lifespan(app: FastAPI):
    async with mcp_server.session_manager.run():
        yield


app = FastAPI(title=APP_NAME, lifespan=lifespan)

app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ["SESSION_SECRET"],
    https_only=True,
    same_site="lax",
)


@app.middleware("http")
async def normalize_mcp_endpoint(request: Request, call_next):
    if request.scope["path"] == "/mcp":
        request.scope["path"] = "/mcp/"
        request.scope["raw_path"] = b"/mcp/"

    return await call_next(request)


# MCP endpoint: /mcp/
app.mount("/mcp", BearerTokenMiddleware(mcp_http_app))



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

    conn.execute("""
        CREATE TABLE IF NOT EXISTS pending_replies (
            approval_token TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            comment_id TEXT NOT NULL,
            reply_text TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            published_reply_id TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS video_uploads (
            upload_id TEXT PRIMARY KEY,
            original_filename TEXT,
            stored_path TEXT NOT NULL,
            file_size INTEGER,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            channel_id TEXT,
            title TEXT,
            description TEXT,
            tags TEXT,
            category_id TEXT,
            privacy_status TEXT DEFAULT 'public',
            approval_token TEXT,
            status TEXT NOT NULL DEFAULT 'uploaded',
            youtube_video_id TEXT,
            youtube_url TEXT,
            error_detail TEXT,
            prepared_at TEXT,
            published_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS thumbnails (
            thumb_id TEXT PRIMARY KEY,
            original_filename TEXT,
            stored_path TEXT NOT NULL,
            file_size INTEGER,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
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
    <p><a href="/reply-approvals">Comment reply approvals</a></p>
    <p><a href="/video-uploads">Video uploads (monitoring)</a></p>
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


def get_channel_credentials(channel_id: str):
    """Retrieve and refresh the encrypted Google credentials for a channel."""
    conn = db()

    row = conn.execute(
        "SELECT encrypted_token FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Channel not found.")

    try:
        token_json = cipher().decrypt(row[0]).decode()
        creds = Credentials.from_authorized_user_info(
            json.loads(token_json),
            SCOPES
        )

        # Refresh expired access tokens automatically.
        if creds.expired and creds.refresh_token:
            creds.refresh(GoogleRequest())

            encrypted = cipher().encrypt(creds.to_json().encode())

            conn.execute(
                "UPDATE channel_tokens SET encrypted_token = ? WHERE channel_id = ?",
                (encrypted, channel_id)
            )
            conn.commit()

        if not creds.valid:
            raise HTTPException(
                status_code=401,
                detail="Google credentials are invalid. Reauthorise this channel."
            )

        return creds

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Could not load Google credentials. Reauthorisation may be required."
        )
    finally:
        conn.close()


@app.get("/channel-stats")
def channel_stats(request: Request):
    """Retrieve lifetime statistics for all connected YouTube channels."""
    require_admin(request)

    conn = db()
    rows = conn.execute(
        "SELECT channel_id, channel_title FROM channel_tokens ORDER BY channel_title"
    ).fetchall()
    conn.close()

    results = []

    for channel_id, stored_title in rows:
        try:
            creds = get_channel_credentials(channel_id)

            youtube = build(
                "youtube",
                "v3",
                credentials=creds,
                cache_discovery=False
            )

            response = youtube.channels().list(
                part="snippet,statistics",
                id=channel_id
            ).execute()

            items = response.get("items", [])

            if not items:
                results.append({
                    "channel_id": channel_id,
                    "title": stored_title,
                    "error": "Channel not returned by YouTube API."
                })
                continue

            item = items[0]
            stats = item.get("statistics", {})

            results.append({
                "channel_id": channel_id,
                "title": item["snippet"]["title"],
                "statistics": {
                    "total_views": int(stats.get("viewCount", 0)),
                    "subscribers": (
                        int(stats["subscriberCount"])
                        if "subscriberCount" in stats else None
                    ),
                    "total_videos": int(stats.get("videoCount", 0)),
                    "subscribers_hidden": stats.get(
                        "hiddenSubscriberCount", False
                    )
                }
            })

        except Exception as exc:
            results.append({
                "channel_id": channel_id,
                "title": stored_title,
                "error": str(exc)[:300]
            })

    return {
        "total_channels": len(rows),
        "channels": results
    }


@app.get("/channel-analytics/{channel_id}")
def channel_analytics(channel_id: str, request: Request):
    """Retrieve 28-day YouTube Analytics for a connected channel."""
    require_admin(request)

    # Only allow channels already connected to this app.
    conn = db()
    row = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Channel not found.")

    creds = get_channel_credentials(channel_id)

    analytics = build(
        "youtubeAnalytics",
        "v2",
        credentials=creds,
        cache_discovery=False
    )

    from datetime import date, timedelta

    end_date = date.today() - timedelta(days=2)
    start_date = end_date - timedelta(days=27)

    response = analytics.reports().query(
        ids="channel==MINE",
        startDate=start_date.isoformat(),
        endDate=end_date.isoformat(),
        metrics="views,estimatedMinutesWatched,averageViewDuration,subscribersGained,subscribersLost"
    ).execute()

    return {
        "channel_id": channel_id,
        "channel_title": row[0],
        "period": {
            "start": start_date.isoformat(),
            "end": end_date.isoformat()
        },
        "column_headers": response.get("columnHeaders", []),
        "rows": response.get("rows", [])
    }


@app.get("/all-channel-analytics")
def all_channel_analytics(request: Request):
    """Retrieve 28-day analytics for every connected channel."""
    require_admin(request)

    from datetime import date, timedelta

    end_date = date.today() - timedelta(days=2)
    start_date = end_date - timedelta(days=27)

    conn = db()
    channels = conn.execute(
        "SELECT channel_id, channel_title FROM channel_tokens ORDER BY channel_title"
    ).fetchall()
    conn.close()

    results = []
    totals = {
        "views": 0,
        "watch_time_minutes": 0,
        "subscribers_gained": 0,
        "subscribers_lost": 0
    }

    for channel_id, title in channels:
        try:
            creds = get_channel_credentials(channel_id)

            analytics = build(
                "youtubeAnalytics",
                "v2",
                credentials=creds,
                cache_discovery=False
            )

            response = analytics.reports().query(
                ids="channel==MINE",
                startDate=start_date.isoformat(),
                endDate=end_date.isoformat(),
                metrics=(
                    "views,estimatedMinutesWatched,"
                    "averageViewDuration,subscribersGained,subscribersLost"
                )
            ).execute()

            rows = response.get("rows", [])

            if rows:
                views, watch_minutes, avg_duration, gained, lost = rows[0]

                views = int(views)
                watch_minutes = int(watch_minutes)
                gained = int(gained)
                lost = int(lost)

                totals["views"] += views
                totals["watch_time_minutes"] += watch_minutes
                totals["subscribers_gained"] += gained
                totals["subscribers_lost"] += lost

                results.append({
                    "channel_id": channel_id,
                    "channel_title": title,
                    "views": views,
                    "watch_time_hours": round(watch_minutes / 60, 2),
                    "average_view_duration_seconds": avg_duration,
                    "subscribers_gained": gained,
                    "subscribers_lost": lost,
                    "net_subscribers": gained - lost
                })
            else:
                results.append({
                    "channel_id": channel_id,
                    "channel_title": title,
                    "message": "No analytics data available for this period."
                })

        except Exception as exc:
            results.append({
                "channel_id": channel_id,
                "channel_title": title,
                "error": str(exc)[:300]
            })

    totals["watch_time_hours"] = round(
        totals["watch_time_minutes"] / 60, 2
    )
    totals["net_subscribers"] = (
        totals["subscribers_gained"] - totals["subscribers_lost"]
    )

    return {
        "period": {
            "start": start_date.isoformat(),
            "end": end_date.isoformat()
        },
        "total_channels": len(channels),
        "channels": results,
        "combined_totals": totals
    }


@app.get("/channel-daily-analytics/{channel_id}")
def channel_daily_analytics(channel_id: str, request: Request):
    """Retrieve daily views and watch time for a channel."""
    require_admin(request)

    from datetime import date, timedelta

    conn = db()
    row = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Channel not found.")

    creds = get_channel_credentials(channel_id)

    analytics = build(
        "youtubeAnalytics",
        "v2",
        credentials=creds,
        cache_discovery=False
    )

    end_date = date.today() - timedelta(days=2)
    start_date = end_date - timedelta(days=27)

    response = analytics.reports().query(
        ids="channel==MINE",
        startDate=start_date.isoformat(),
        endDate=end_date.isoformat(),
        metrics="views,estimatedMinutesWatched,subscribersGained",
        dimensions="day",
        sort="day"
    ).execute()

    daily_results = []

    for item in response.get("rows", []):
        daily_results.append({
            "date": item[0],
            "views": int(item[1]),
            "watch_time_minutes": int(item[2]),
            "subscribers_gained": int(item[3])
        })

    return {
        "channel_id": channel_id,
        "channel_title": row[0],
        "period": {
            "start": start_date.isoformat(),
            "end": end_date.isoformat()
        },
        "daily_results": daily_results
    }


@app.get("/channel-videos/{channel_id}")
def channel_videos(channel_id: str, request: Request):
    """Retrieve top 50 videos and their 28-day analytics."""
    require_admin(request)

    from datetime import date, timedelta

    conn = db()
    row = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Channel not found.")

    creds = get_channel_credentials(channel_id)

    analytics = build(
        "youtubeAnalytics",
        "v2",
        credentials=creds,
        cache_discovery=False
    )

    youtube = build(
        "youtube",
        "v3",
        credentials=creds,
        cache_discovery=False
    )

    end_date = date.today() - timedelta(days=2)
    start_date = end_date - timedelta(days=27)

    response = analytics.reports().query(
        ids="channel==MINE",
        startDate=start_date.isoformat(),
        endDate=end_date.isoformat(),
        metrics=(
            "views,estimatedMinutesWatched,averageViewDuration,"
            "averageViewPercentage,subscribersGained,subscribersLost,"
            "likes,comments,shares"
        ),
        dimensions="video",
        sort="-views",
        maxResults=50
    ).execute()

    rows = response.get("rows", [])

    video_ids = [item[0] for item in rows]

    video_details = {}

    if video_ids:
        details_response = youtube.videos().list(
            part="snippet,contentDetails",
            id=",".join(video_ids)
        ).execute()

        for item in details_response.get("items", []):
            video_details[item["id"]] = {
                "title": item["snippet"]["title"],
                "published_at": item["snippet"]["publishedAt"],
                "thumbnail": item["snippet"].get(
                    "thumbnails", {}
                ).get("high", {}).get("url"),
                "duration": item["contentDetails"]["duration"]
            }

    videos = []

    for item in rows:
        video_id = item[0]

        videos.append({
            "video_id": video_id,
            **video_details.get(video_id, {}),
            "views": int(item[1]),
            "watch_time_hours": round(int(item[2]) / 60, 2),
            "average_view_duration_seconds": item[3],
            "average_view_percentage": item[4],
            "subscribers_gained": int(item[5]),
            "subscribers_lost": int(item[6]),
            "likes": int(item[7]),
            "comments": int(item[8]),
            "shares": int(item[9])
        })

    return {
        "channel_id": channel_id,
        "channel_title": row[0],
        "period": {
            "start": start_date.isoformat(),
            "end": end_date.isoformat()
        },
        "total_videos_returned": len(videos),
        "videos": videos
    }


@app.get("/channel-comments/{channel_id}")
def channel_comments(channel_id: str, request: Request):
    """Retrieve the latest 100 published comment threads for a channel."""
    require_admin(request)

    conn = db()
    row = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Channel not found.")

    creds = get_channel_credentials(channel_id)

    youtube = build(
        "youtube",
        "v3",
        credentials=creds,
        cache_discovery=False
    )

    try:
        response = youtube.commentThreads().list(
            part="snippet",
            allThreadsRelatedToChannelId=channel_id,
            maxResults=100,
            order="time",
            textFormat="plainText"
        ).execute()

        items = response.get("items", [])

        video_ids = list({
            item.get("snippet", {}).get("videoId")
            for item in items
            if item.get("snippet", {}).get("videoId")
        })

        video_titles = {}

        # YouTube accepts up to 50 video IDs per request.
        for i in range(0, len(video_ids), 50):
            batch = video_ids[i:i + 50]

            video_response = youtube.videos().list(
                part="snippet",
                id=",".join(batch)
            ).execute()

            for video in video_response.get("items", []):
                video_titles[video["id"]] = video["snippet"]["title"]

        comments = []

        for thread in items:
            thread_snippet = thread.get("snippet", {})
            top_comment = thread_snippet.get("topLevelComment", {})
            comment = top_comment.get("snippet", {})
            video_id = thread_snippet.get("videoId")

            comments.append({
                "channel_id": channel_id,
                "channel_title": row[0],
                "thread_id": thread.get("id"),
                "comment_id": top_comment.get("id"),
                "video_id": video_id,
                "video_title": video_titles.get(
                    video_id, "Channel comment"
                ),
                "author": comment.get("authorDisplayName"),
                "text": comment.get("textDisplay"),
                "published_at": comment.get("publishedAt"),
                "like_count": comment.get("likeCount", 0),
                "total_replies": thread_snippet.get(
                    "totalReplyCount", 0
                ),
                "has_replies": (
                    thread_snippet.get("totalReplyCount", 0) > 0
                )
            })

        return {
            "channel_id": channel_id,
            "channel_title": row[0],
            "total_comments_returned": len(comments),
            "next_page_token": response.get("nextPageToken"),
            "comments": comments
        }

    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"YouTube comments API error: {str(exc)[:300]}"
        )



@app.get("/comment-replies/{channel_id}/{comment_id}")
def comment_replies(
    channel_id: str,
    comment_id: str,
    request: Request
):
    """Retrieve replies for a comment belonging to a connected channel."""
    require_admin(request)

    conn = db()
    row = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="Channel not found."
        )

    creds = get_channel_credentials(channel_id)

    youtube = build(
        "youtube",
        "v3",
        credentials=creds,
        cache_discovery=False
    )

    try:
        # Verify the parent comment belongs to the specified channel.
        parent = youtube.comments().list(
            part="snippet",
            id=comment_id
        ).execute()

        if not parent.get("items"):
            raise HTTPException(
                status_code=404,
                detail="Comment not found."
            )

        parent_snippet = parent["items"][0]["snippet"]

        if parent_snippet.get("channelId") != channel_id:
            raise HTTPException(
                status_code=403,
                detail="Comment does not belong to this channel."
            )

        response = youtube.comments().list(
            part="snippet",
            parentId=comment_id,
            maxResults=100,
            textFormat="plainText"
        ).execute()

        replies = []

        for reply in response.get("items", []):
            snippet = reply.get("snippet", {})

            replies.append({
                "reply_id": reply.get("id"),
                "author": snippet.get("authorDisplayName"),
                "text": snippet.get("textDisplay"),
                "published_at": snippet.get("publishedAt"),
                "like_count": snippet.get("likeCount", 0)
            })

        return {
            "channel_id": channel_id,
            "channel_title": row[0],
            "parent_comment_id": comment_id,
            "total_replies_returned": len(replies),
            "replies": replies
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"YouTube API error: {str(exc)[:300]}"
        )



@app.get("/all-channel-comments")
def all_channel_comments(request: Request):
    """Retrieve recent comments from all connected channels."""
    require_admin(request)

    conn = db()
    channels = conn.execute(
        "SELECT channel_id, channel_title FROM channel_tokens ORDER BY channel_title"
    ).fetchall()
    conn.close()

    all_comments = []
    errors = []

    for channel_id, title in channels:
        try:
            creds = get_channel_credentials(channel_id)

            youtube = build(
                "youtube",
                "v3",
                credentials=creds,
                cache_discovery=False
            )

            response = youtube.commentThreads().list(
                part="snippet",
                allThreadsRelatedToChannelId=channel_id,
                maxResults=100,
                order="time",
                textFormat="plainText"
            ).execute()

            items = response.get("items", [])

            video_ids = list({
                item.get("snippet", {}).get("videoId")
                for item in items
                if item.get("snippet", {}).get("videoId")
            })

            video_titles = {}

            # YouTube accepts up to 50 video IDs per request.
            for i in range(0, len(video_ids), 50):
                batch = video_ids[i:i + 50]

                video_response = youtube.videos().list(
                    part="snippet",
                    id=",".join(batch)
                ).execute()

                for video in video_response.get("items", []):
                    video_titles[video["id"]] = (
                        video["snippet"]["title"]
                    )

            for thread in items:
                thread_snippet = thread.get("snippet", {})
                top_comment = thread_snippet.get(
                    "topLevelComment", {}
                )
                comment = top_comment.get("snippet", {})

                video_id = thread_snippet.get("videoId")
                comment_id = top_comment.get("id")

                total_replies = thread_snippet.get(
                    "totalReplyCount", 0
                )

                # Check whether this channel has replied.
                replies = []
                reply_check_error = None

                if total_replies > 0 and comment_id:
                    try:
                        replies_response = youtube.comments().list(
                            part="snippet",
                            parentId=comment_id,
                            maxResults=100,
                            textFormat="plainText"
                        ).execute()

                        replies = replies_response.get("items", [])

                    except Exception as reply_exc:
                        reply_check_error = str(reply_exc)[:200]

                owner_replied = any(
                    reply.get("snippet", {})
                         .get("authorChannelId", {})
                         .get("value") == channel_id
                    for reply in replies
                )

                # A failed reply lookup must not be labelled unanswered.
                if reply_check_error:
                    reply_status = "unknown"
                elif owner_replied:
                    reply_status = "replied"
                else:
                    reply_status = "needs_reply"

                comment_text = comment.get("textDisplay", "")
                words = comment_text.lower().split()

                repetitive = (
                    len(words) >= 12
                    and len(set(words)) / len(words) < 0.35
                )

                all_comments.append({
                    "channel_id": channel_id,
                    "channel_title": title,
                    "thread_id": thread.get("id"),
                    "comment_id": comment_id,
                    "video_id": video_id,
                    "video_title": video_titles.get(
                        video_id, "Channel comment"
                    ),
                    "author": comment.get("authorDisplayName"),
                    "text": comment_text,
                    "published_at": comment.get("publishedAt"),
                    "like_count": comment.get("likeCount", 0),
                    "total_replies": total_replies,
                    "has_replies": total_replies > 0,
                    "owner_replied": (
                        owner_replied if not reply_check_error else None
                    ),
                    "reply_status": reply_status,
                    "reply_check_error": reply_check_error,
                    "moderation_flag": (
                        "repetitive_text" if repetitive else "none"
                    )
                })

        except Exception as exc:
            errors.append({
                "channel_id": channel_id,
                "channel_title": title,
                "error": str(exc)[:300]
            })

    all_comments.sort(
        key=lambda item: item.get("published_at", ""),
        reverse=True
    )

    return {
        "total_channels": len(channels),
        "total_comments": len(all_comments),
        "channels_with_errors": errors,
        "comments": all_comments
    }


# ============================================================
# MCP READ-ONLY TOOLS
# These tools are protected by MCP_ACCESS_TOKEN middleware.
# Existing browser routes continue to require admin login.
# ============================================================

def _mcp_internal_request() -> Request:
    """
    Internal request used to reuse existing route logic.
    This is not an incoming HTTP request and is only used
    after the MCP bearer-token authentication has succeeded.
    """
    return Request({
        "type": "http",
        "method": "GET",
        "path": "/mcp",
        "headers": [],
        "session": {"admin": True},
    })


@mcp_server.tool()
def list_channels() -> dict:
    """List all YouTube channels connected to this manager."""
    return channels(_mcp_internal_request())


@mcp_server.tool()
def get_channel_stats() -> dict:
    """Get lifetime views, subscribers and video counts for all connected channels."""
    return channel_stats(_mcp_internal_request())


@mcp_server.tool()
def get_channel_analytics(channel_id: str) -> dict:
    """Get 28-day YouTube Analytics for one connected channel."""
    return channel_analytics(channel_id, _mcp_internal_request())


@mcp_server.tool()
def get_all_channel_analytics() -> dict:
    """Get 28-day analytics and combined totals across all connected channels."""
    return all_channel_analytics(_mcp_internal_request())


@mcp_server.tool()
def get_daily_analytics(channel_id: str) -> dict:
    """Get daily views, watch time and subscribers gained for a connected channel."""
    return channel_daily_analytics(channel_id, _mcp_internal_request())


@mcp_server.tool()
def get_top_videos(channel_id: str) -> dict:
    """Get the top 50 videos and their 28-day performance metrics for a channel."""
    return channel_videos(channel_id, _mcp_internal_request())


@mcp_server.tool()
def get_channel_comments(channel_id: str) -> dict:
    """Retrieve the latest 100 comment threads for one connected channel."""
    return channel_comments(channel_id, _mcp_internal_request())


@mcp_server.tool()
def get_all_channel_comments() -> dict:
    """Retrieve recent comments across all connected channels, including reply status."""
    return all_channel_comments(_mcp_internal_request())


@mcp_server.tool()
def get_comment_replies(channel_id: str, comment_id: str) -> dict:
    """Retrieve replies to a comment after verifying it belongs to the specified channel."""
    return comment_replies(
        channel_id,
        comment_id,
        _mcp_internal_request()
    )


# ============================================================
# CREATOR RESEARCH TOOLS — public data, read-only
# ============================================================

def _any_credentials():
    """Credentials from any one connected channel, for public read-only API calls."""
    conn = db()
    row = conn.execute(
        "SELECT channel_id FROM channel_tokens ORDER BY channel_title LIMIT 1"
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(
            status_code=400,
            detail="Connect at least one channel first (needed to call the YouTube API)."
        )
    return get_channel_credentials(row[0])


@mcp_server.tool()
def research_keywords(seed: str, deep: bool = False) -> dict:
    """
    Find real YouTube search phrases for a seed keyword using YouTube's public
    autocomplete. Free — uses no YouTube Data API quota. Set deep=true to also
    expand the seed with a-z for long-tail ideas (slower, still free).
    Search volumes are NOT returned: YouTube exposes no official volume data.
    """
    seed = (seed or "").strip()
    if not seed:
        raise HTTPException(status_code=400, detail="seed keyword is required.")

    def suggest(term):
        url = (
            "https://suggestqueries.google.com/complete/search"
            "?client=firefox&ds=yt&q=" + quote(term)
        )
        req = UrlRequest(url, headers={"User-Agent": "youtube-mcp-manager"})
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        return data[1] if isinstance(data, list) and len(data) > 1 else []

    ideas = []
    seen = set()
    terms = [seed]
    if deep:
        terms += [f"{seed} {c}" for c in "abcdefghijklmnopqrstuvwxyz"]

    for term in terms:
        try:
            for s in suggest(term):
                k = s.lower()
                if k not in seen:
                    seen.add(k)
                    ideas.append(s)
        except Exception:
            continue  # skip a failed term, keep the rest

    if not ideas:
        raise HTTPException(
            status_code=502,
            detail="Autocomplete returned nothing; try another seed."
        )

    return {"seed": seed, "count": len(ideas), "keywords": ideas}


@mcp_server.tool()
def find_outliers(channel: str, multiplier: float = 2.0) -> dict:
    """
    Find a channel's breakout videos: recent uploads whose view count is at least
    `multiplier`x the channel's median views. Works on ANY public channel.
    `channel` is a channel ID (UC...) or a handle (@name). Looks at the latest
    50 uploads only. Costs ~3 YouTube Data API units per call.
    """
    channel = (channel or "").strip()
    if not channel:
        raise HTTPException(status_code=400, detail="channel ID or @handle is required.")

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )

    if channel.startswith("UC") and " " not in channel:
        meta = youtube.channels().list(
            part="contentDetails,snippet", id=channel
        ).execute()
    else:
        handle = channel if channel.startswith("@") else "@" + channel
        meta = youtube.channels().list(
            part="contentDetails,snippet", forHandle=handle
        ).execute()

    items = meta.get("items", [])
    if not items:
        raise HTTPException(status_code=404, detail="Channel not found.")

    ch = items[0]
    uploads = ch.get("contentDetails", {}).get("relatedPlaylists", {}).get("uploads")

    video_ids = []
    if uploads:
        try:
            pl = youtube.playlistItems().list(
                part="contentDetails", playlistId=uploads, maxResults=50
            ).execute()
            video_ids = [i["contentDetails"]["videoId"] for i in pl.get("items", [])]
        except HttpError:
            video_ids = []  # uploads playlist missing/empty for a channel with no public videos

    stats = []
    if video_ids:
        stats = youtube.videos().list(
            part="snippet,statistics", id=",".join(video_ids)
        ).execute().get("items", [])

    vids = []
    for v in stats:
        views = int(v.get("statistics", {}).get("viewCount", 0))
        vids.append({
            "video_id": v["id"],
            "title": v["snippet"]["title"],
            "published_at": v["snippet"]["publishedAt"],
            "views": views,
            "url": f"https://www.youtube.com/watch?v={v['id']}",
        })

    if not vids:
        raise HTTPException(status_code=404, detail="Channel has no public videos to analyze.")

    median = statistics.median([v["views"] for v in vids]) or 1
    for v in vids:
        v["vs_median"] = round(v["views"] / median, 2)

    outliers = sorted(
        [v for v in vids if v["views"] >= multiplier * median],
        key=lambda v: v["vs_median"],
        reverse=True,
    )

    return {
        "channel": ch["snippet"]["title"],
        "videos_analyzed": len(vids),
        "median_views": int(median),
        "multiplier": multiplier,
        "outlier_count": len(outliers),
        "outliers": outliers,
    }


def _video_id(s: str) -> str:
    """Accept a YouTube video ID or any common URL and return the 11-char ID."""
    s = (s or "").strip()
    if not s:
        raise HTTPException(status_code=400, detail="video ID or URL is required.")
    m = re.search(r"(?:v=|youtu\.be/|/shorts/|/embed/)([A-Za-z0-9_-]{11})", s)
    if m:
        return m.group(1)
    if re.fullmatch(r"[A-Za-z0-9_-]{11}", s):
        return s
    raise HTTPException(status_code=400, detail="Could not parse a video ID from that input.")


@mcp_server.tool()
def search_youtube(
    query: str,
    kind: str = "video",
    max_results: int = 25,
    order: str = "relevance",
) -> dict:
    """
    Search YouTube for videos or channels by keyword. kind: 'video' or 'channel'.
    order: relevance|date|viewCount|rating. Videos are returned with view/like/
    comment counts, sorted by views. Costs ~101 YouTube Data API units per call.
    """
    query = (query or "").strip()
    if not query:
        raise HTTPException(status_code=400, detail="query is required.")
    if kind not in ("video", "channel"):
        raise HTTPException(status_code=400, detail="kind must be 'video' or 'channel'.")
    max_results = max(1, min(int(max_results), 50))

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    resp = youtube.search().list(
        part="snippet", q=query, type=kind, order=order, maxResults=max_results
    ).execute()

    results = []
    ids = []
    for it in resp.get("items", []):
        sn = it["snippet"]
        if kind == "video":
            vid = it["id"]["videoId"]
            ids.append(vid)
            results.append({
                "video_id": vid,
                "title": sn["title"],
                "channel": sn["channelTitle"],
                "channel_id": sn["channelId"],
                "published_at": sn["publishedAt"],
                "url": f"https://www.youtube.com/watch?v={vid}",
            })
        else:
            cid = it["id"]["channelId"]
            results.append({
                "channel_id": cid,
                "title": sn["title"],
                "description": sn.get("description", ""),
                "url": f"https://www.youtube.com/channel/{cid}",
            })

    if kind == "video" and ids:
        stats = youtube.videos().list(
            part="statistics", id=",".join(ids)
        ).execute().get("items", [])
        sm = {v["id"]: v.get("statistics", {}) for v in stats}
        for r in results:
            st = sm.get(r["video_id"], {})
            r["views"] = int(st.get("viewCount", 0))
            r["likes"] = int(st.get("likeCount", 0))
            r["comments"] = int(st.get("commentCount", 0))
        results.sort(key=lambda r: r["views"], reverse=True)

    return {"query": query, "kind": kind, "count": len(results), "results": results}


@mcp_server.tool()
def trending_videos(
    region_code: str = "US",
    category_id: str = None,
    max_results: int = 25,
) -> dict:
    """
    The most popular videos right now for a region (e.g. 'US', 'GB', 'PK') and an
    optional YouTube category ID. Good for spotting what's hot. ~1 Data API unit.
    """
    max_results = max(1, min(int(max_results), 50))
    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    kw = dict(
        part="snippet,statistics",
        chart="mostPopular",
        regionCode=region_code,
        maxResults=max_results,
    )
    if category_id:
        kw["videoCategoryId"] = str(category_id)

    resp = youtube.videos().list(**kw).execute()
    out = []
    for v in resp.get("items", []):
        sn = v["snippet"]
        st = v.get("statistics", {})
        out.append({
            "video_id": v["id"],
            "title": sn["title"],
            "channel": sn["channelTitle"],
            "published_at": sn["publishedAt"],
            "views": int(st.get("viewCount", 0)),
            "url": f"https://www.youtube.com/watch?v={v['id']}",
        })
    return {"region": region_code, "category_id": category_id, "count": len(out), "videos": out}


@mcp_server.tool()
def analyze_video(video: str) -> dict:
    """
    Breakdown of any public video: views, likes, comments, engagement rate,
    duration, description and (for videos you own) tags. `video` is a video ID or
    URL. ~1 Data API unit.
    """
    vid = _video_id(video)
    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    items = youtube.videos().list(
        part="snippet,statistics,contentDetails", id=vid
    ).execute().get("items", [])
    if not items:
        raise HTTPException(status_code=404, detail="Video not found.")

    v = items[0]
    sn = v["snippet"]
    st = v.get("statistics", {})
    views = int(st.get("viewCount", 0))
    likes = int(st.get("likeCount", 0))
    comments = int(st.get("commentCount", 0))
    engagement = round((likes + comments) / views * 100, 2) if views else 0

    return {
        "video_id": vid,
        "title": sn["title"],
        "channel": sn["channelTitle"],
        "channel_id": sn["channelId"],
        "published_at": sn["publishedAt"],
        "duration": v["contentDetails"]["duration"],
        "views": views,
        "likes": likes,
        "comments": comments,
        "engagement_rate_pct": engagement,
        "tags": sn.get("tags", []),
        "description": sn.get("description", ""),
        "url": f"https://www.youtube.com/watch?v={vid}",
    }


@mcp_server.tool()
def audit_channel(channel: str) -> dict:
    """
    Overview of any public channel: subscribers, total views/videos, recent upload
    cadence, and recent-video view averages with the top recent videos. `channel`
    is a channel ID (UC...) or a handle (@name). Recent window = latest 50 uploads.
    ~3 Data API units.
    """
    channel = (channel or "").strip()
    if not channel:
        raise HTTPException(status_code=400, detail="channel ID or @handle is required.")

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    if channel.startswith("UC") and " " not in channel:
        meta = youtube.channels().list(
            part="snippet,statistics,contentDetails", id=channel
        ).execute()
    else:
        handle = channel if channel.startswith("@") else "@" + channel
        meta = youtube.channels().list(
            part="snippet,statistics,contentDetails", forHandle=handle
        ).execute()

    items = meta.get("items", [])
    if not items:
        raise HTTPException(status_code=404, detail="Channel not found.")

    ch = items[0]
    st = ch.get("statistics", {})
    uploads = ch.get("contentDetails", {}).get("relatedPlaylists", {}).get("uploads")

    vids = []
    if uploads:
        try:
            pl = youtube.playlistItems().list(
                part="contentDetails", playlistId=uploads, maxResults=50
            ).execute()
            vids = [i["contentDetails"]["videoId"] for i in pl.get("items", [])]
        except HttpError:
            vids = []  # uploads playlist missing/empty for a channel with no public videos

    recent = []
    if vids:
        vs = youtube.videos().list(
            part="snippet,statistics", id=",".join(vids)
        ).execute().get("items", [])
        for v in vs:
            recent.append({
                "video_id": v["id"],
                "title": v["snippet"]["title"],
                "published_at": v["snippet"]["publishedAt"],
                "views": int(v.get("statistics", {}).get("viewCount", 0)),
            })

    views_list = [r["views"] for r in recent]
    cadence = None
    dates = sorted(r["published_at"] for r in recent)
    if len(dates) >= 2:
        from datetime import datetime
        d0 = datetime.fromisoformat(dates[0].replace("Z", "+00:00"))
        d1 = datetime.fromisoformat(dates[-1].replace("Z", "+00:00"))
        span_weeks = max((d1 - d0).days, 1) / 7
        cadence = round(len(dates) / span_weeks, 2)  # uploads per week

    top = sorted(recent, key=lambda r: r["views"], reverse=True)[:5]

    return {
        "channel": ch["snippet"]["title"],
        "channel_id": ch["id"],
        "subscribers": int(st.get("subscriberCount", 0)),
        "total_views": int(st.get("viewCount", 0)),
        "total_videos": int(st.get("videoCount", 0)),
        "recent_sample": len(recent),
        "recent_avg_views": int(statistics.mean(views_list)) if views_list else 0,
        "recent_median_views": int(statistics.median(views_list)) if views_list else 0,
        "uploads_per_week_recent": cadence,
        "top_recent_videos": top,
    }


@mcp_server.tool()
def estimate_earnings(
    monthly_views: int,
    rpm_low: float = 1.0,
    rpm_high: float = 5.0,
) -> dict:
    """
    Rough monthly ad-revenue range from a view count and an RPM range (USD earned
    per 1000 monetized views). Estimate only — real RPM varies a lot by niche,
    geography and season.
    """
    v = max(int(monthly_views), 0)
    return {
        "monthly_views": v,
        "rpm_low": rpm_low,
        "rpm_high": rpm_high,
        "est_monthly_low_usd": round(v / 1000 * rpm_low, 2),
        "est_monthly_high_usd": round(v / 1000 * rpm_high, 2),
    }


@mcp_server.tool()
def keyword_score(keyword: str) -> dict:
    """
    A rough read on a YouTube keyword: autocomplete demand signals plus a
    competition estimate from the current top results. Returns a 0-100 competition
    score (heuristic) with the raw signals behind it. This is NOT an exact search
    volume — YouTube publishes none; use it to compare terms. ~101 Data API units.
    """
    keyword = (keyword or "").strip()
    if not keyword:
        raise HTTPException(status_code=400, detail="keyword is required.")

    try:
        ideas = research_keywords(keyword).get("keywords", [])
    except Exception:
        ideas = []

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    sr = youtube.search().list(
        part="snippet", q=keyword, type="video", order="relevance", maxResults=20
    ).execute()
    total_results = int(sr.get("pageInfo", {}).get("totalResults", 0))
    ids = [it["id"]["videoId"] for it in sr.get("items", []) if it["id"].get("videoId")]

    median_views = 0
    recent_share = 0.0
    if ids:
        vs = youtube.videos().list(
            part="snippet,statistics", id=",".join(ids)
        ).execute().get("items", [])
        views = [int(v.get("statistics", {}).get("viewCount", 0)) for v in vs]
        median_views = int(statistics.median(views)) if views else 0
        from datetime import datetime, timezone, timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        recent = sum(
            1 for v in vs
            if datetime.fromisoformat(
                v["snippet"]["publishedAt"].replace("Z", "+00:00")
            ) >= cutoff
        )
        recent_share = round(recent / len(vs), 2) if vs else 0.0

    # Competition rises with how big the top videos are (log of median views).
    competition = min(100, round(math.log10(median_views + 1) * 14)) if median_views else 0
    verdict = "Low" if competition < 40 else "Medium" if competition < 70 else "High"

    return {
        "keyword": keyword,
        "autocomplete_ideas": len(ideas),
        "sample_ideas": ideas[:10],
        "competing_results_estimate": total_results,
        "top_median_views": median_views,
        "recent_share_90d": recent_share,
        "competition_score": competition,
        "competition": verdict,
        "note": "Heuristic estimate. YouTube publishes no exact search volume; "
                "compare terms against each other, not as absolute numbers.",
    }


@mcp_server.tool()
def rank_check(keyword: str, video: str, max_results: int = 50) -> dict:
    """
    Find where a video ranks in YouTube search for a keyword (relevance order).
    `video` is a video ID or URL. Checks the top `max_results` (max 50).
    ~100 Data API units.
    """
    keyword = (keyword or "").strip()
    if not keyword:
        raise HTTPException(status_code=400, detail="keyword is required.")
    vid = _video_id(video)
    max_results = max(1, min(int(max_results), 50))

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    sr = youtube.search().list(
        part="snippet", q=keyword, type="video", order="relevance", maxResults=max_results
    ).execute()
    items = sr.get("items", [])

    for i, it in enumerate(items, 1):
        if it["id"].get("videoId") == vid:
            return {
                "keyword": keyword,
                "video_id": vid,
                "rank": i,
                "checked_top": len(items),
                "title": it["snippet"]["title"],
            }

    return {
        "keyword": keyword,
        "video_id": vid,
        "rank": None,
        "checked_top": len(items),
        "note": f"Not found in the top {len(items)} results.",
    }


@mcp_server.tool()
def compare_channels(channels: str) -> dict:
    """
    Side-by-side overview of up to 5 channels. `channels` is a comma-separated list
    of channel IDs (UC...) or handles (@name). ~3 Data API units per channel.
    """
    lst = [c.strip() for c in (channels or "").split(",") if c.strip()][:5]
    if not lst:
        raise HTTPException(status_code=400, detail="provide at least one channel ID or @handle.")

    rows = []
    for c in lst:
        try:
            a = audit_channel(c)
            rows.append({
                "channel": a["channel"],
                "channel_id": a["channel_id"],
                "subscribers": a["subscribers"],
                "total_views": a["total_views"],
                "total_videos": a["total_videos"],
                "recent_avg_views": a["recent_avg_views"],
                "recent_median_views": a["recent_median_views"],
                "uploads_per_week_recent": a["uploads_per_week_recent"],
            })
        except Exception as e:
            rows.append({"channel": c, "error": getattr(e, "detail", str(e))})

    return {"count": len(rows), "channels": rows}


@mcp_server.tool()
def score_title(title: str) -> dict:
    """
    Heuristic 0-100 score for a YouTube title, with specific notes on how to improve
    it. No API quota. Judges length/truncation, numbers, power/curiosity words,
    ALL-CAPS shouting, brackets and punctuation. A guide for comparing titles, not a
    guarantee of clicks.
    """
    title = (title or "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="title is required.")

    n = len(title)
    words = title.split()
    POWER = {
        "how", "why", "best", "top", "new", "easy", "fast", "free", "secret",
        "proven", "ultimate", "mistake", "mistakes", "stop", "never", "always",
        "worst", "vs", "before", "after", "truth", "nobody", "everyone", "now",
        "finally", "wrong", "real", "actually",
    }

    score = 50
    notes = []

    # Length — YouTube shows roughly 60 chars before truncating in many places.
    if n < 20:
        notes.append("Very short — add a hook or specifics.")
    elif n <= 60:
        score += 10
    elif n <= 70:
        notes.append(f"{n} chars — may truncate on some screens; aim for <=60.")
    else:
        score -= 10
        notes.append(f"{n} chars — likely cut off in search/suggested; trim to <=60.")

    if re.search(r"\d", title):
        score += 10
    else:
        notes.append("No number — specific numbers (3, 7, 2026) tend to lift clicks.")

    hits = {w.strip(".,!?:\"'").lower() for w in words} & POWER
    if hits:
        score += min(15, 5 * len(hits))
    else:
        notes.append("No power/curiosity word (how, why, best, secret, mistake...).")

    caps = [w for w in words if len(w) >= 3 and w.isupper()]
    if len(caps) >= 3:
        score -= 10
        notes.append("Too many ALL-CAPS words — reads as spam; cap one for emphasis.")
    elif caps:
        score += 3

    if re.search(r"[\(\[].+[\)\]]", title):
        score += 5  # a bracketed context cue, e.g. (2026) or [Tutorial]
    if "?" in title:
        score += 3

    score = max(0, min(100, score))
    verdict = "Strong" if score >= 75 else "Okay" if score >= 55 else "Weak"
    if not notes:
        notes.append("Solid — test it against one alternative to be sure.")

    return {"title": title, "length": n, "score": score, "verdict": verdict, "notes": notes}


@mcp_server.tool()
def best_time_to_post(channel: str) -> dict:
    """
    Which weekday and hour a channel's recent uploads performed best, from each
    video's publish time (UTC) vs its views. `channel` is a channel ID (UC...) or a
    handle (@name). Latest 50 uploads. A signal, not a rule — needs enough videos.
    ~3 Data API units.
    """
    channel = (channel or "").strip()
    if not channel:
        raise HTTPException(status_code=400, detail="channel ID or @handle is required.")

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    if channel.startswith("UC") and " " not in channel:
        meta = youtube.channels().list(part="contentDetails,snippet", id=channel).execute()
    else:
        handle = channel if channel.startswith("@") else "@" + channel
        meta = youtube.channels().list(part="contentDetails,snippet", forHandle=handle).execute()

    items = meta.get("items", [])
    if not items:
        raise HTTPException(status_code=404, detail="Channel not found.")

    ch = items[0]
    uploads = ch.get("contentDetails", {}).get("relatedPlaylists", {}).get("uploads")
    video_ids = []
    if uploads:
        try:
            pl = youtube.playlistItems().list(
                part="contentDetails", playlistId=uploads, maxResults=50
            ).execute()
            video_ids = [i["contentDetails"]["videoId"] for i in pl.get("items", [])]
        except HttpError:
            video_ids = []

    stats = []
    if video_ids:
        stats = youtube.videos().list(
            part="snippet,statistics", id=",".join(video_ids)
        ).execute().get("items", [])

    from datetime import datetime
    DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    rows = []
    for v in stats:
        dt = datetime.fromisoformat(v["snippet"]["publishedAt"].replace("Z", "+00:00"))
        rows.append({
            "dow": dt.weekday(),
            "hour": dt.hour,
            "views": int(v.get("statistics", {}).get("viewCount", 0)),
        })

    if len(rows) < 5:
        return {
            "channel": ch["snippet"]["title"],
            "videos_analyzed": len(rows),
            "note": "Not enough recent uploads to judge timing (need 5+).",
        }

    def by(key):
        agg = {}
        for r in rows:
            agg.setdefault(r[key], []).append(r["views"])
        return {
            k: {"median_views": round(statistics.median(vs)), "videos": len(vs)}
            for k, vs in sorted(agg.items())
        }

    def best(slots):
        # One hit video must not make a slot "best", so a slot needs 3+ videos.
        ok = {k: v["median_views"] for k, v in slots.items() if v["videos"] >= 3}
        return max(ok, key=ok.get) if ok else None

    by_day = {DAYS[k]: v for k, v in by("dow").items()}
    by_hour = by("hour")
    return {
        "channel": ch["snippet"]["title"],
        "videos_analyzed": len(rows),
        "timezone": "UTC",
        "best_day": best(by_day),
        "best_hour_utc": best(by_hour),
        "by_day": by_day,
        "by_hour_utc": by_hour,
        "note": "Median views by publish time (UTC). Only days/hours with 3+ videos can be "
                "best; null means too little data. A signal, not a rule.",
    }


@mcp_server.tool()
def video_comments(video: str, max_results: int = 20) -> dict:
    """
    Top comments on any public video, ordered by likes — useful for content ideas and
    the questions an audience is asking. `video` is a video ID or URL. ~1-3 Data API
    units.
    """
    vid = _video_id(video)
    max_results = max(1, min(int(max_results), 50))

    youtube = build(
        "youtube", "v3", credentials=_any_credentials(), cache_discovery=False
    )
    try:
        resp = youtube.commentThreads().list(
            part="snippet", videoId=vid, maxResults=max_results,
            order="relevance", textFormat="plainText",
        ).execute()
    except HttpError:
        raise HTTPException(status_code=404, detail="Comments are disabled, or the video was not found.")

    out = []
    for it in resp.get("items", []):
        c = it["snippet"]["topLevelComment"]["snippet"]
        out.append({
            "author": c.get("authorDisplayName"),
            "text": c.get("textDisplay"),
            "likes": int(c.get("likeCount", 0)),
            "published_at": c.get("publishedAt"),
        })
    out.sort(key=lambda c: c["likes"], reverse=True)
    return {"video_id": vid, "count": len(out), "comments": out}


# ============================================================
# COMMENT REPLY DRAFTING — NO PUBLISHING
# ============================================================

@mcp_server.tool()
def prepare_comment_reply(
    channel_id: str,
    comment_id: str,
    reply_text: str
) -> dict:
    """
    Prepare a YouTube comment reply for human approval.
    This tool NEVER publishes a reply.
    """

    reply_text = reply_text.strip()

    if not reply_text:
        raise ValueError("Reply text cannot be empty.")

    if len(reply_text) > 10000:
        raise ValueError("Reply text exceeds the allowed length.")

    # Confirm that the channel is connected.
    conn = db()

    row = conn.execute(
        """
        SELECT channel_title
        FROM channel_tokens
        WHERE channel_id = ?
        """,
        (channel_id,)
    ).fetchone()

    conn.close()

    if not row:
        raise ValueError("This channel is not connected.")

    channel_title = row[0]

    # Verify that the comment exists and belongs to this channel.
    creds = get_channel_credentials(channel_id)

    youtube = build(
        "youtube",
        "v3",
        credentials=creds,
        cache_discovery=False
    )

    response = youtube.comments().list(
        part="snippet",
        id=comment_id
    ).execute()

    items = response.get("items", [])

    if not items:
        raise ValueError("Comment not found.")

    comment = items[0]
    comment_snippet = comment.get("snippet", {})

    if comment_snippet.get("channelId") != channel_id:
        raise ValueError("Comment does not belong to this channel.")

    # Generate a secure, unique approval token.
    approval_token = secrets.token_urlsafe(32)

    conn = db()

    conn.execute(
        """
        INSERT INTO pending_replies (
            approval_token,
            channel_id,
            comment_id,
            reply_text,
            status
        )
        VALUES (?, ?, ?, ?, 'pending')
        """,
        (
            approval_token,
            channel_id,
            comment_id,
            reply_text
        )
    )

    conn.commit()
    conn.close()

    return {
        "status": "pending_approval",
        "channel": channel_title,
        "comment_id": comment_id,
        "comment_author": comment_snippet.get("authorDisplayName"),
        "original_comment": comment_snippet.get("textDisplay"),
        "proposed_reply": reply_text,
        "message": (
            "Reply saved for review. Nothing has been published. "
            "Sign in to your YouTube MCP Manager and open "
            "/reply-approvals to review it."
        )
    }


# ============================================================
# ADMIN REPLY APPROVAL PAGE
# ============================================================

@app.get("/reply-approvals")
def reply_approvals(request: Request):
    require_admin(request)

    conn = db()
    rows = conn.execute("""
        SELECT
            approval_token,
            channel_id,
            comment_id,
            reply_text,
            created_at
        FROM pending_replies
        WHERE status = 'pending'
        ORDER BY created_at DESC
    """).fetchall()
    conn.close()

    items = ""

    for token, channel_id, comment_id, reply_text, created_at in rows:
        safe_token = html.escape(token)
        safe_channel = html.escape(channel_id)
        safe_comment = html.escape(comment_id)
        safe_reply = html.escape(reply_text)
        safe_date = html.escape(created_at or "")

        items += f"""
        <div style="border:1px solid #ccc;padding:16px;margin:16px 0;border-radius:8px;">
            <p><b>Channel:</b> {safe_channel}</p>
            <p><b>Comment ID:</b> {safe_comment}</p>
            <p><b>Proposed reply:</b></p>
            <blockquote>{safe_reply}</blockquote>
            <p><small>Created: {safe_date}</small></p>

            <form method="post" action="/reply-approvals/{safe_token}/approve"
                  style="display:inline;">
                <button type="submit"
                        style="background:#16803c;color:white;padding:10px 18px;">
                    Approve and publish
                </button>
            </form>

            <form method="post" action="/reply-approvals/{safe_token}/reject"
                  style="display:inline;margin-left:10px;">
                <button type="submit"
                        style="background:#b42318;color:white;padding:10px 18px;">
                    Reject
                </button>
            </form>
        </div>
        """

    if not items:
        items = "<p>No replies are waiting for approval.</p>"

    return HTMLResponse(f"""
    <html>
    <head><title>Reply approvals</title></head>
    <body style="font-family:Arial;max-width:850px;margin:40px auto;padding:20px;">
        <h2>YouTube Reply Approvals</h2>
        <p>Review every proposed reply before publication.</p>
        <p><a href="/">Back to manager</a></p>
        {items}
    </body>
    </html>
    """)

# ============================================================
# APPROVE AND PUBLISH A COMMENT REPLY
# ============================================================

@app.post("/reply-approvals/{approval_token}/approve")
def approve_comment_reply(
    approval_token: str,
    request: Request
):
    require_admin(request)

    conn = db()

    row = conn.execute("""
        SELECT channel_id, comment_id, reply_text
        FROM pending_replies
        WHERE approval_token = ?
          AND status = 'pending'
    """, (approval_token,)).fetchone()

    if not row:
        conn.close()
        raise HTTPException(
            status_code=404,
            detail="Pending reply not found or already processed."
        )

    channel_id, comment_id, reply_text = row

    # Lock this approval against duplicate submissions.
    updated = conn.execute("""
        UPDATE pending_replies
        SET status = 'publishing'
        WHERE approval_token = ?
          AND status = 'pending'
    """, (approval_token,))

    if updated.rowcount != 1:
        conn.close()
        raise HTTPException(
            status_code=409,
            detail="This reply has already been processed."
        )

    conn.commit()
    conn.close()

    try:
        creds = get_channel_credentials(channel_id)

        youtube = build(
            "youtube",
            "v3",
            credentials=creds,
            cache_discovery=False
        )

        response = youtube.comments().insert(
            part="snippet",
            body={
                "snippet": {
                    "parentId": comment_id,
                    "textOriginal": reply_text
                }
            }
        ).execute()

        published_reply_id = response.get("id")

        if not published_reply_id:
            raise RuntimeError("YouTube did not return a reply ID.")

        conn = db()
        conn.execute("""
            UPDATE pending_replies
            SET status = 'published',
                published_reply_id = ?
            WHERE approval_token = ?
        """, (published_reply_id, approval_token))
        conn.commit()
        conn.close()

        return RedirectResponse(
            "/reply-approvals",
            status_code=303
        )

    except Exception as exc:
        conn = db()
        conn.execute("""
            UPDATE pending_replies
            SET status = 'error'
            WHERE approval_token = ?
              AND status = 'publishing'
        """, (approval_token,))
        conn.commit()
        conn.close()

        raise HTTPException(
            status_code=502,
            detail=(
                "Reply publication could not be confirmed. "
                "The reply has been marked as error to prevent "
                "an accidental duplicate. Check YouTube before retrying. "
                + str(exc)[:200]
            )
        )


# ============================================================
# REJECT A COMMENT REPLY
# ============================================================

@app.post("/reply-approvals/{approval_token}/reject")
def reject_comment_reply(
    approval_token: str,
    request: Request
):
    require_admin(request)

    conn = db()

    updated = conn.execute("""
        UPDATE pending_replies
        SET status = 'rejected'
        WHERE approval_token = ?
          AND status = 'pending'
    """, (approval_token,))

    conn.commit()
    conn.close()

    if updated.rowcount != 1:
        raise HTTPException(
            status_code=404,
            detail="Pending reply not found or already processed."
        )

    return RedirectResponse(
        "/reply-approvals",
        status_code=303
    )


# ============================================================
# VIDEO UPLOAD — LOCAL FILE TRANSFER ENDPOINT
# Authenticated with its own UPLOAD_TOKEN (separate from the
# MCP token). The local uploader script streams the file here.
# ============================================================

def _safe_video_extension(filename: str) -> str:
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in ALLOWED_VIDEO_EXT:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Allowed: {sorted(ALLOWED_VIDEO_EXT)}"
        )
    return ext


@app.post("/upload")
async def upload_video(request: Request):
    """Receive a streamed video file from the local uploader and store it on /data."""
    expected = os.environ.get("UPLOAD_TOKEN", "")
    authorization = request.headers.get("authorization", "")
    supplied = authorization[7:] if authorization.startswith("Bearer ") else ""

    if not expected or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorized upload.")

    # Never trust the client filename for a path: keep the basename only.
    original_filename = os.path.basename(
        request.headers.get("x-filename", "video.mp4")
    )
    ext = _safe_video_extension(original_filename)

    declared = request.headers.get("content-length")
    limit_mb = MAX_UPLOAD_BYTES // (1024 * 1024)
    if declared and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {limit_mb} MB limit."
        )

    upload_id = secrets.token_urlsafe(16)
    Path(UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
    stored_path = os.path.join(UPLOAD_DIR, f"{upload_id}{ext}")

    total = 0
    try:
        with open(stored_path, "wb") as f:
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds the {limit_mb} MB limit."
                    )
                f.write(chunk)
    except HTTPException:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise
    except Exception as exc:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise HTTPException(
            status_code=500,
            detail=f"Upload failed: {str(exc)[:200]}"
        )

    if total == 0:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise HTTPException(status_code=400, detail="No file data was received.")

    conn = db()
    conn.execute(
        """
        INSERT INTO video_uploads (
            upload_id, original_filename, stored_path, file_size, status
        ) VALUES (?, ?, ?, ?, 'uploaded')
        """,
        (upload_id, original_filename, stored_path, total)
    )
    conn.commit()
    conn.close()

    return {
        "upload_id": upload_id,
        "original_filename": original_filename,
        "file_size": total,
        "status": "uploaded",
        "message": (
            "Video received and stored. Next, call prepare_video_upload "
            "with this upload_id to set the publishing details."
        )
    }


def _safe_image_extension(filename: str) -> str:
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in ALLOWED_IMAGE_EXT:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported image type '{ext}'. Allowed: {sorted(ALLOWED_IMAGE_EXT)}"
        )
    return ext


@app.post("/upload-thumbnail")
async def upload_thumbnail(request: Request):
    """Receive a streamed thumbnail image and store it on /data (auth: UPLOAD_TOKEN)."""
    expected = os.environ.get("UPLOAD_TOKEN", "")
    authorization = request.headers.get("authorization", "")
    supplied = authorization[7:] if authorization.startswith("Bearer ") else ""

    if not expected or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorized upload.")

    original_filename = os.path.basename(
        request.headers.get("x-filename", "thumbnail.jpg")
    )
    ext = _safe_image_extension(original_filename)

    declared = request.headers.get("content-length")
    limit_mb = MAX_THUMB_BYTES // (1024 * 1024)
    if declared and declared.isdigit() and int(declared) > MAX_THUMB_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Thumbnail exceeds the {limit_mb} MB limit."
        )

    thumb_id = secrets.token_urlsafe(16)
    Path(THUMBNAIL_DIR).mkdir(parents=True, exist_ok=True)
    stored_path = os.path.join(THUMBNAIL_DIR, f"{thumb_id}{ext}")

    total = 0
    try:
        with open(stored_path, "wb") as f:
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_THUMB_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Thumbnail exceeds the {limit_mb} MB limit."
                    )
                f.write(chunk)
    except HTTPException:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise
    except Exception as exc:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise HTTPException(
            status_code=500,
            detail=f"Thumbnail upload failed: {str(exc)[:200]}"
        )

    if total == 0:
        if os.path.exists(stored_path):
            os.remove(stored_path)
        raise HTTPException(status_code=400, detail="No image data was received.")

    conn = db()
    conn.execute(
        """
        INSERT INTO thumbnails (
            thumb_id, original_filename, stored_path, file_size
        ) VALUES (?, ?, ?, ?)
        """,
        (thumb_id, original_filename, stored_path, total)
    )
    conn.commit()
    conn.close()

    return {
        "thumb_id": thumb_id,
        "original_filename": original_filename,
        "file_size": total,
        "status": "stored",
        "message": (
            "Thumbnail received. Use set_video_thumbnail with this thumb_id "
            "and the target youtube_video_id."
        )
    }


# ============================================================
# VIDEO PUBLISHING — MCP TOOLS
# prepare = store metadata + hold for approval (never publishes)
# publish = only runs with the approval_token AND confirm=true
# ============================================================

@mcp_server.tool()
def prepare_video_upload(
    upload_id: str,
    channel_id: str,
    title: str,
    description: str = "",
    tags: list = None,
    category_id: str = DEFAULT_CATEGORY_ID,
    privacy_status: str = "public"
) -> dict:
    """
    Prepare an already-uploaded video for publishing and hold it for approval.
    This tool NEVER publishes. It stores the metadata and returns an approval_token.
    Publishing happens only via publish_approved_video after the user approves.
    """
    title = (title or "").strip()
    if not title:
        raise ValueError("Title is required.")
    if len(title) > 100:
        raise ValueError("Title must be 100 characters or fewer (YouTube limit).")
    if len(description or "") > 5000:
        raise ValueError("Description must be 5000 characters or fewer (YouTube limit).")
    if privacy_status not in ("public", "unlisted", "private"):
        raise ValueError("privacy_status must be public, unlisted or private.")
    tags = tags or []
    if not isinstance(tags, list):
        raise ValueError("tags must be a list of strings.")

    conn = db()
    row = conn.execute(
        "SELECT status, stored_path, original_filename FROM video_uploads WHERE upload_id = ?",
        (upload_id,)
    ).fetchone()

    if not row:
        conn.close()
        raise ValueError("Unknown upload_id. Upload the file first.")

    status, stored_path, original_filename = row

    if status in ("publishing", "published"):
        conn.close()
        raise ValueError(f"This upload is already '{status}' and cannot be re-prepared.")

    if not stored_path or not os.path.exists(stored_path):
        conn.close()
        raise ValueError("The uploaded file is missing on the server. Please upload it again.")

    ch = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()

    if not ch:
        conn.close()
        raise ValueError("This channel is not connected.")

    channel_title = ch[0]
    approval_token = secrets.token_urlsafe(32)

    conn.execute(
        """
        UPDATE video_uploads
        SET channel_id = ?, title = ?, description = ?, tags = ?,
            category_id = ?, privacy_status = ?, approval_token = ?,
            status = 'pending_approval', prepared_at = CURRENT_TIMESTAMP,
            error_detail = NULL
        WHERE upload_id = ?
        """,
        (
            channel_id, title, description or "", json.dumps(tags),
            category_id or DEFAULT_CATEGORY_ID, privacy_status,
            approval_token, upload_id
        )
    )
    conn.commit()
    conn.close()

    return {
        "status": "pending_approval",
        "upload_id": upload_id,
        "approval_token": approval_token,
        "channel": channel_title,
        "channel_id": channel_id,
        "title": title,
        "description": description or "",
        "tags": tags,
        "category_id": category_id or DEFAULT_CATEGORY_ID,
        "privacy_status": privacy_status,
        "video_file": original_filename,
        "message": (
            "Metadata saved. NOTHING has been published. Show these details to the "
            "user and ask for explicit approval. Only after the user approves, call "
            "publish_approved_video with this approval_token and confirm=true."
        )
    }


@mcp_server.tool()
def list_pending_video_uploads() -> dict:
    """List all videos that are prepared and awaiting approval to publish."""
    conn = db()
    rows = conn.execute(
        """
        SELECT upload_id, channel_id, title, privacy_status,
               original_filename, file_size, prepared_at
        FROM video_uploads
        WHERE status = 'pending_approval'
        ORDER BY prepared_at DESC
        """
    ).fetchall()
    titles = dict(
        conn.execute("SELECT channel_id, channel_title FROM channel_tokens").fetchall()
    )
    conn.close()

    pending = []
    for upload_id, channel_id, title, privacy, fname, size, prepared_at in rows:
        pending.append({
            "upload_id": upload_id,
            "channel_id": channel_id,
            "channel": titles.get(channel_id, channel_id),
            "title": title,
            "privacy_status": privacy,
            "video_file": fname,
            "file_size_mb": round((size or 0) / (1024 * 1024), 1),
            "prepared_at": prepared_at
        })

    return {"pending_count": len(pending), "pending_uploads": pending}


@mcp_server.tool()
def get_video_upload_status(upload_id: str) -> dict:
    """Get the full current status and details of one video upload."""
    conn = db()
    row = conn.execute(
        """
        SELECT upload_id, original_filename, file_size, channel_id, title,
               description, tags, category_id, privacy_status, status,
               youtube_video_id, youtube_url, error_detail,
               uploaded_at, prepared_at, published_at
        FROM video_uploads
        WHERE upload_id = ?
        """,
        (upload_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise ValueError("Unknown upload_id.")

    keys = [
        "upload_id", "original_filename", "file_size", "channel_id", "title",
        "description", "tags", "category_id", "privacy_status", "status",
        "youtube_video_id", "youtube_url", "error_detail",
        "uploaded_at", "prepared_at", "published_at"
    ]
    data = dict(zip(keys, row))

    if data.get("tags"):
        try:
            data["tags"] = json.loads(data["tags"])
        except Exception:
            pass

    return data


@mcp_server.tool()
def reject_video_upload(upload_id: str) -> dict:
    """Mark a prepared video as rejected so it will not be published."""
    conn = db()
    updated = conn.execute(
        """
        UPDATE video_uploads
        SET status = 'rejected'
        WHERE upload_id = ? AND status = 'pending_approval'
        """,
        (upload_id,)
    )
    conn.commit()
    conn.close()

    if updated.rowcount != 1:
        raise ValueError(
            "No pending upload with that id (already published, rejected, or unknown)."
        )

    return {
        "status": "rejected",
        "upload_id": upload_id,
        "message": "Upload rejected. It will not be published."
    }


@mcp_server.tool()
def set_video_thumbnail(
    channel_id: str,
    youtube_video_id: str,
    thumb_id: str
) -> dict:
    """
    Set a custom thumbnail on an already-published YouTube video.
    Upload the image first via the /upload-thumbnail endpoint to get a thumb_id.
    The video must belong to the given connected channel.
    """
    conn = db()
    row = conn.execute(
        "SELECT stored_path FROM thumbnails WHERE thumb_id = ?",
        (thumb_id,)
    ).fetchone()

    if not row:
        conn.close()
        raise ValueError("Unknown thumb_id. Upload the thumbnail first.")

    stored_path = row[0]

    ch = conn.execute(
        "SELECT channel_title FROM channel_tokens WHERE channel_id = ?",
        (channel_id,)
    ).fetchone()
    conn.close()

    if not ch:
        raise ValueError("This channel is not connected.")

    if not stored_path or not os.path.exists(stored_path):
        raise ValueError("The thumbnail file is missing on the server. Upload it again.")

    creds = get_channel_credentials(channel_id)
    youtube = build("youtube", "v3", credentials=creds, cache_discovery=False)

    try:
        media = MediaFileUpload(stored_path, resumable=False)
        youtube.thumbnails().set(
            videoId=youtube_video_id,
            media_body=media
        ).execute()
    except Exception as exc:
        raise ValueError(
            "Could not set the thumbnail. The channel may need to be verified "
            "for custom thumbnails, or the video id may be wrong. Details: "
            + str(exc)[:400]
        )

    return {
        "status": "thumbnail_set",
        "channel": ch[0],
        "youtube_video_id": youtube_video_id,
        "youtube_url": f"https://www.youtube.com/watch?v={youtube_video_id}",
        "thumbnail_file": os.path.basename(stored_path),
        "message": "Custom thumbnail set successfully."
    }


@mcp_server.tool()
def publish_approved_video(
    upload_id: str,
    approval_token: str,
    confirm: bool = False
) -> dict:
    """
    Publish a prepared video to YouTube. Requires the approval_token returned by
    prepare_video_upload AND confirm=true. Only call this after the user has
    explicitly approved publishing in the conversation.
    """
    if confirm is not True:
        raise ValueError(
            "Refusing to publish: confirm must be true, and only after the user "
            "has explicitly approved this specific video."
        )

    conn = db()
    row = conn.execute(
        """
        SELECT channel_id, title, description, tags, category_id,
               privacy_status, stored_path, approval_token, status
        FROM video_uploads
        WHERE upload_id = ?
        """,
        (upload_id,)
    ).fetchone()

    if not row:
        conn.close()
        raise ValueError("Unknown upload_id.")

    (channel_id, title, description, tags_json, category_id,
     privacy_status, stored_path, stored_token, status) = row

    if status != "pending_approval":
        conn.close()
        raise ValueError(f"Upload is '{status}', not awaiting approval. Cannot publish.")

    if not stored_token or not hmac.compare_digest(approval_token or "", stored_token):
        conn.close()
        raise ValueError("Invalid approval token. Re-run prepare_video_upload.")

    if not title or not channel_id:
        conn.close()
        raise ValueError("Missing title or channel. Re-run prepare_video_upload.")

    if not stored_path or not os.path.exists(stored_path):
        conn.close()
        raise ValueError("The uploaded file is missing on the server. Please upload it again.")

    # Lock against duplicate or concurrent publishing.
    locked = conn.execute(
        """
        UPDATE video_uploads
        SET status = 'publishing'
        WHERE upload_id = ? AND status = 'pending_approval'
        """,
        (upload_id,)
    )
    if locked.rowcount != 1:
        conn.close()
        raise ValueError("This upload is already being published or was processed.")
    conn.commit()
    conn.close()

    try:
        creds = get_channel_credentials(channel_id)
        youtube = build("youtube", "v3", credentials=creds, cache_discovery=False)

        try:
            tags = json.loads(tags_json) if tags_json else []
        except Exception:
            tags = []

        body = {
            "snippet": {
                "title": title,
                "description": description or "",
                "tags": tags,
                "categoryId": category_id or DEFAULT_CATEGORY_ID,
            },
            "status": {
                "privacyStatus": privacy_status or "public",
                "selfDeclaredMadeForKids": False,
            },
        }

        media = MediaFileUpload(
            stored_path,
            chunksize=8 * 1024 * 1024,
            resumable=True
        )

        insert_request = youtube.videos().insert(
            part="snippet,status",
            body=body,
            media_body=media
        )

        response = None
        while response is None:
            _progress, response = insert_request.next_chunk()

        video_id = response.get("id")
        if not video_id:
            raise RuntimeError("YouTube did not return a video ID.")

        video_url = f"https://www.youtube.com/watch?v={video_id}"

        conn = db()
        conn.execute(
            """
            UPDATE video_uploads
            SET status = 'published', youtube_video_id = ?, youtube_url = ?,
                published_at = CURRENT_TIMESTAMP, error_detail = NULL
            WHERE upload_id = ?
            """,
            (video_id, video_url, upload_id)
        )
        conn.commit()
        conn.close()

        return {
            "status": "published",
            "upload_id": upload_id,
            "youtube_video_id": video_id,
            "youtube_url": video_url,
            "privacy_status": privacy_status or "public",
            "message": "Video published successfully."
        }

    except Exception as exc:
        detail = str(exc)[:500]
        conn = db()
        conn.execute(
            """
            UPDATE video_uploads
            SET status = 'error', error_detail = ?
            WHERE upload_id = ? AND status = 'publishing'
            """,
            (detail, upload_id)
        )
        conn.commit()
        conn.close()

        raise ValueError(
            "Publishing could not be confirmed. The upload is marked 'error' to "
            "avoid an accidental duplicate. Check YouTube Studio before retrying. "
            "Details: " + detail
        )


# ============================================================
# ADMIN BACKUP PAGE — read-only monitoring of video uploads
# Approval happens in the Claude conversation, not here.
# ============================================================

@app.get("/video-uploads")
def video_uploads_page(request: Request):
    require_admin(request)

    conn = db()
    rows = conn.execute(
        """
        SELECT upload_id, channel_id, title, status, privacy_status,
               original_filename, file_size, youtube_url, error_detail,
               uploaded_at, published_at
        FROM video_uploads
        ORDER BY uploaded_at DESC
        """
    ).fetchall()
    conn.close()

    body = ""
    for (upload_id, channel_id, title, status, privacy, fname,
         size, yt_url, error_detail, uploaded_at, published_at) in rows:
        size_mb = round((size or 0) / (1024 * 1024), 1)
        link = (
            f'<a href="{html.escape(yt_url)}">{html.escape(yt_url)}</a>'
            if yt_url else ""
        )
        body += f"""
        <tr>
            <td>{html.escape(uploaded_at or "")}</td>
            <td>{html.escape(title or "(not prepared)")}</td>
            <td>{html.escape(fname or "")} ({size_mb} MB)</td>
            <td>{html.escape(channel_id or "")}</td>
            <td><b>{html.escape(status or "")}</b></td>
            <td>{html.escape(privacy or "")}</td>
            <td>{link}</td>
            <td>{html.escape((error_detail or "")[:200])}</td>
        </tr>
        """

    if not body:
        body = '<tr><td colspan="8">No video uploads yet.</td></tr>'

    return HTMLResponse(f"""
    <html>
    <head><title>Video uploads</title></head>
    <body style="font-family:Arial;max-width:1100px;margin:40px auto;padding:20px;">
        <h2>Video uploads (monitoring)</h2>
        <p>Read-only. Approval and publishing happen in the Claude conversation.</p>
        <p><a href="/">Back to manager</a></p>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;">
            <tr>
                <th>Uploaded</th><th>Title</th><th>File</th><th>Channel</th>
                <th>Status</th><th>Privacy</th><th>YouTube URL</th><th>Error</th>
            </tr>
            {body}
        </table>
    </body>
    </html>
    """)


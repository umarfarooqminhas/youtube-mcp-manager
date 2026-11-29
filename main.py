import html
import os
import json
import sqlite3
import hmac
import secrets
from pathlib import Path
from urllib.parse import urlencode
from contextlib import asynccontextmanager

from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from starlette.middleware.sessions import SessionMiddleware
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.credentials import Credentials

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

APP_NAME = "YouTube MCP Manager"
DB_PATH = os.getenv("DB_PATH", "/data/tokens.db")

SCOPES = [
    "https://www.googleapis.com/auth/youtube.upload",
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/yt-analytics.readonly",
]


# MCP server
mcp_server = MCPServer("YouTube MCP Manager")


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


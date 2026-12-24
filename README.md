# YouTube MCP Manager

A self-hosted [MCP](https://modelcontextprotocol.io) server that lets an MCP client
(e.g. Claude) manage your own YouTube channels: read analytics and comments, draft
comment replies for your approval, and **upload and publish videos** — with every
publish gated behind explicit approval in the conversation.

It runs as a small [FastAPI](https://fastapi.tiangolo.com) app on
[Railway](https://railway.app), stores OAuth tokens **encrypted** on a persistent
volume, and exposes its tools over an authenticated MCP endpoint.

> You host your **own** copy: your own Google OAuth app, your own Railway deploy,
> your own secrets. Nothing here contains any credentials — set yours in Railway.

## What it can do

MCP tools exposed at `/mcp/`:

| Area | Tools |
|------|-------|
| Channels | `list_channels`, `get_channel_stats`, `test_connection` |
| Analytics | `get_channel_analytics`, `get_all_channel_analytics`, `get_daily_analytics`, `get_top_videos` |
| Comments | `get_channel_comments`, `get_all_channel_comments`, `get_comment_replies`, `prepare_comment_reply` |
| Publishing | `prepare_video_upload`, `publish_approved_video`, `list_pending_video_uploads`, `get_video_upload_status`, `reject_video_upload`, `set_video_thumbnail` |

A read-only web dashboard (`/`, `/channels`, `/reply-approvals`, `/video-uploads`)
lets you watch state; all approvals happen in the MCP client, not the dashboard.

### How publishing works (two channels)

MCP cannot carry large binaries, so the **video file** and the **publish decision**
travel separately:

1. The file is streamed to an authenticated `POST /upload` endpoint (Bearer
   `UPLOAD_TOKEN`) and stored on the Railway volume. You get an `upload_id`.
2. `prepare_video_upload` records the metadata (title, description, tags, privacy…)
   and returns an `approval_token`. **Nothing is published.**
3. You review the details and approve in chat.
4. `publish_approved_video(upload_id, approval_token, confirm=true)` uploads it to
   YouTube and returns the video URL.

## Prerequisites

- A [Railway](https://railway.app) account.
- A [Google Cloud](https://console.cloud.google.com) project with the **YouTube Data
  API v3** and **YouTube Analytics API** enabled.
- Python 3.11+ locally (only to generate secrets and, optionally, to run the uploader).

## Setup

### 1. Google OAuth client

1. In Google Cloud → **APIs & Services → Library**, enable **YouTube Data API v3**
   and **YouTube Analytics API**.
2. **APIs & Services → OAuth consent screen**: configure it, add yourself as a test
   user, and add these scopes:
   - `https://www.googleapis.com/auth/youtube.upload`
   - `https://www.googleapis.com/auth/youtube.readonly`
   - `https://www.googleapis.com/auth/youtube.force-ssl`
   - `https://www.googleapis.com/auth/yt-analytics.readonly`
3. **APIs & Services → Credentials → Create credentials → OAuth client ID → Web
   application**. Save the **Client ID** and **Client secret**.
4. Leave the redirect URI for now — you'll add it once you have a Railway domain
   (step 3).

### 2. Deploy to Railway

1. Create a new Railway project from this repository.
2. **Settings → Networking → Generate Domain** to get a public URL.
3. **Add a Volume mounted at `/data`** (OAuth tokens and uploads are stored there).

### 3. Finish the OAuth redirect

Set your redirect URI to `https://YOUR-RAILWAY-DOMAIN/oauth2/callback`, and add that
exact URL to your Google OAuth client's **Authorized redirect URIs**.

### 4. Generate secrets locally

```bash
# SESSION_SECRET
python -c "import secrets; print(secrets.token_urlsafe(48))"

# TOKEN_ENCRYPTION_KEY (Fernet)
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# MCP_ACCESS_TOKEN and UPLOAD_TOKEN (run twice)
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 5. Set Railway variables

Add these under **Railway → Variables** (see `.env.example`):

| Variable | Value |
|----------|-------|
| `GOOGLE_CLIENT_ID` | from step 1 |
| `GOOGLE_CLIENT_SECRET` | from step 1 |
| `GOOGLE_REDIRECT_URI` | `https://YOUR-RAILWAY-DOMAIN/oauth2/callback` |
| `SESSION_SECRET` | generated |
| `ADMIN_PASSWORD` | a long, unique password for the dashboard |
| `TOKEN_ENCRYPTION_KEY` | generated Fernet key |
| `MCP_ACCESS_TOKEN` | generated — the Bearer token for the MCP endpoint |
| `UPLOAD_TOKEN` | generated — the Bearer token for the upload endpoint |
| `DB_PATH` | `/data/tokens.db` |

Optional overrides (defaults shown): `UPLOAD_DIR=/data/uploads`,
`THUMBNAIL_DIR=/data/thumbnails`, `MAX_UPLOAD_MB=2048`.

### 6. Connect your channel

1. Open `https://YOUR-RAILWAY-DOMAIN/login` and sign in with `ADMIN_PASSWORD`.
2. Go to `/auth/google`, complete Google consent, then open `/channels` to confirm
   the channel is connected.

### 7. Add the MCP endpoint to your client

Point your MCP client at `https://YOUR-RAILWAY-DOMAIN/mcp/` with an
`Authorization: Bearer <MCP_ACCESS_TOKEN>` header.

## Uploading and publishing a video

`tools/upload_to_railway.py` is a dependency-free helper (Python standard library
only) that streams a file to your server. It reads the token from the `UPLOAD_TOKEN`
environment variable — it never prints or logs it.

```bash
# set UPLOAD_TOKEN in your environment first (same value as Railway)
python tools/upload_to_railway.py "C:\path\to\video.mp4" \
  --server https://YOUR-RAILWAY-DOMAIN
# prints: upload_id: <id>

# optional custom thumbnail
python tools/upload_to_railway.py "C:\path\to\thumb.jpg" \
  --server https://YOUR-RAILWAY-DOMAIN --kind thumbnail
# prints: thumb_id: <id>
```

Then, in your MCP client:

1. `prepare_video_upload(upload_id, channel_id, title, description, tags, privacy_status)`
   → returns an `approval_token`.
2. Review and approve.
3. `publish_approved_video(upload_id, approval_token, confirm=true)` → returns the URL.
4. Optional: `set_video_thumbnail(channel_id, youtube_video_id, thumb_id)`.

## Security notes

- Secrets live only in Railway Variables. **Never commit `.env`, client secrets,
  refresh tokens, or downloaded credentials** (`.gitignore` already excludes them).
- OAuth refresh tokens are encrypted at rest with your `TOKEN_ENCRYPTION_KEY`.
- The MCP and upload endpoints require their Bearer tokens; the dashboard requires
  `ADMIN_PASSWORD`. Keep the deploy private to you.
- Google OAuth apps left in **Testing** mode can expire refresh tokens after 7 days;
  publish the consent screen (or keep re-authorizing) for long-lived use.

## Local development

```bash
pip install -r requirements.txt
# provide the same variables via a local .env or your shell, then:
uvicorn main:app --reload
```

`DB_PATH`, `UPLOAD_DIR`, and `THUMBNAIL_DIR` default to `/data/...`; override them for
local runs (e.g. `DB_PATH=./tokens.db`).

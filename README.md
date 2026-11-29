# YouTube MCP Manager — OAuth bootstrap

This starter deploys the secure OAuth callback and channel-discovery foundation.
It is not yet the complete MCP publishing server. We will add MCP tools after
confirming Google OAuth and persistent token storage work correctly.

## Railway setup

1. Deploy this repository as a Railway service.
2. Generate a public domain in Settings → Networking.
3. Attach a Railway Volume mounted at `/data`.
4. Add the environment variables from `.env.example` in Railway Variables, including a strong unique `ADMIN_PASSWORD`.
5. Set `GOOGLE_REDIRECT_URI` to `https://YOUR-DOMAIN/oauth2/callback`.
6. Add that exact URI to Google Cloud → Google Auth Platform → Clients →
   your Web application client → Authorized redirect URIs.
7. Deploy changes and open `/auth/google`.
8. Open `/login`, sign in with `ADMIN_PASSWORD`, then use `/auth/google`. Complete Google consent and open `/channels`.

Generate secrets locally:
- SESSION_SECRET: `python -c "import secrets; print(secrets.token_urlsafe(48))"`
- TOKEN_ENCRYPTION_KEY: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

Security:
- Never commit `.env`, client secrets, refresh tokens, or downloaded credentials.
- Keep the service private to you; before real use, add authentication/access control
  to the dashboard and MCP endpoint.
- Google OAuth Testing-mode refresh tokens for external apps can expire after 7 days.

## Video upload and publishing

Videos are published to YouTube directly from Claude, with explicit approval in
the conversation. The file itself travels over a normal authenticated HTTPS
upload (MCP cannot carry large binaries), and the metadata/approval/publishing
flow over MCP tools.

Workflow:
1. Claude Code runs `tools/upload_to_railway.py "C:\path\to\video.mp4"` on the
   PC. It streams the file to `POST /upload` and returns an `upload_id`.
2. MCP tool `prepare_video_upload(upload_id, channel_id, title, ...)` stores the
   metadata and returns an `approval_token`. Nothing is published.
3. Claude shows the details and asks you to approve.
4. After your explicit approval, `publish_approved_video(upload_id,
   approval_token, confirm=true)` uploads it to YouTube as `public` and returns
   the URL. Other tools: `list_pending_video_uploads`, `get_video_upload_status`,
   `reject_video_upload`.

Railway variable required:
- `UPLOAD_TOKEN`: a long random string. Set the same value on the PC (environment
  variable `UPLOAD_TOKEN`) so the uploader can authenticate. Generate with
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

Optional Railway variables: `UPLOAD_DIR` (default `/data/uploads`),
`MAX_UPLOAD_MB` (default `2048`).

The admin page `/video-uploads` is a read-only monitor; approval stays in chat.

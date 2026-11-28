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

#!/usr/bin/env python3
"""
Local uploader for the YouTube MCP Manager.

Streams a video file from this PC to the Railway server's /upload endpoint and
prints the upload_id on success. Claude Code runs this after creating a video,
passing the exact local path. Nothing is published here -- publishing happens
later through the MCP tools, only after you approve in the conversation.

Usage:
    python upload_to_railway.py "C:\\path\\to\\video.mp4"

The upload token is read from the UPLOAD_TOKEN environment variable, so it is
never shown on the command line or in logs. Do not paste the token into chat.
"""
import argparse
import http.client
import json
import os
import sys
from urllib.parse import urlparse

DEFAULT_SERVER = os.getenv(
    "RAILWAY_UPLOAD_URL",
    "https://youtube-mcp-manager-api-production.up.railway.app/upload",
)
ALLOWED_EXT = {".mp4", ".mov", ".webm", ".avi", ".mkv", ".m4v"}
ALLOWED_IMAGE_EXT = {".jpg", ".jpeg", ".png"}
CHUNK = 1024 * 1024  # 1 MB


def main():
    parser = argparse.ArgumentParser(
        description="Upload a local video file to the YouTube MCP Manager on Railway."
    )
    parser.add_argument("file", help="Path to the local file (video, or image for a thumbnail)")
    parser.add_argument("--server", default=DEFAULT_SERVER, help="Upload endpoint URL")
    parser.add_argument("--kind", choices=["video", "thumbnail"], default="video",
                        help="What to upload: a video (default) or a thumbnail image")
    args = parser.parse_args()

    if args.kind == "thumbnail":
        allowed = ALLOWED_IMAGE_EXT
        if args.server.endswith("/upload"):
            args.server = args.server[: -len("/upload")] + "/upload-thumbnail"
    else:
        allowed = ALLOWED_EXT

    token = os.getenv("UPLOAD_TOKEN", "").strip()
    if not token:
        print(
            "ERROR: Set the UPLOAD_TOKEN environment variable before running.",
            file=sys.stderr,
        )
        return 2

    path = args.file
    if not os.path.isfile(path):
        print(f"ERROR: File not found: {path}", file=sys.stderr)
        return 2

    ext = os.path.splitext(path)[1].lower()
    if ext not in allowed:
        print(
            f"ERROR: Unsupported file type '{ext}'. Allowed: {sorted(allowed)}",
            file=sys.stderr,
        )
        return 2

    size = os.path.getsize(path)
    filename = os.path.basename(path)

    parsed = urlparse(args.server)
    if parsed.scheme != "https":
        print("ERROR: Server URL must use https.", file=sys.stderr)
        return 2
    host = parsed.hostname
    port = parsed.port or 443
    endpoint = parsed.path or "/upload"

    print(f"Uploading {filename} ({size / 1024 / 1024:.1f} MB) to {host}{endpoint} ...")

    conn = http.client.HTTPSConnection(host, port, timeout=600)
    conn.putrequest("POST", endpoint)
    conn.putheader("Authorization", f"Bearer {token}")
    conn.putheader("Content-Type", "application/octet-stream")
    conn.putheader("X-Filename", filename)
    conn.putheader("Content-Length", str(size))
    conn.endheaders()

    sent = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            conn.send(chunk)
            sent += len(chunk)
            pct = sent * 100 // size if size else 100
            print(f"\r  {pct}% ({sent / 1024 / 1024:.1f} MB)", end="", flush=True)
    print()

    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()

    if resp.status != 200:
        print(f"ERROR: Server returned {resp.status}: {raw[:300]}", file=sys.stderr)
        return 1

    try:
        data = json.loads(raw)
    except Exception:
        print(f"ERROR: Unexpected response: {raw[:300]}", file=sys.stderr)
        return 1

    print("SUCCESS")
    if data.get("thumb_id"):
        print(f"thumb_id: {data.get('thumb_id')}")
    else:
        print(f"upload_id: {data.get('upload_id')}")
    print(f"file_size: {data.get('file_size')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

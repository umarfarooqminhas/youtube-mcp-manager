"""Offline self-check for the MCP tools. No network or real keys.

Run from the project folder: python tools/test_tools.py
"""
import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("SESSION_SECRET", "test-only")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main  # noqa: E402
from googleapiclient.errors import HttpError  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402


def fake_youtube(videos):
    """videos: list of (publishedAt, views)."""
    yt = MagicMock()
    yt.channels().list().execute.return_value = {"items": [{
        "snippet": {"title": "Test"},
        "contentDetails": {"relatedPlaylists": {"uploads": "UU1"}},
    }]}
    yt.playlistItems().list().execute.return_value = {
        "items": [{"contentDetails": {"videoId": str(i)}} for i in range(len(videos))]
    }
    yt.videos().list().execute.return_value = {"items": [
        {"id": str(i), "snippet": {"title": "t", "publishedAt": d}, "statistics": {"viewCount": n}}
        for i, (d, n) in enumerate(videos)
    ]}
    yt.commentThreads().list().execute.side_effect = HttpError(MagicMock(status=404), b"{}")
    main.build = lambda *a, **k: yt


def error_from(tool, args):
    try:
        asyncio.run(main.mcp_server.call_tool(tool, args))
    except ToolError as exc:
        return str(exc)
    raise AssertionError(f"{tool} should have failed")


main._any_credentials = lambda: None

# Titles
assert main.score_title("my video")["verdict"] == "Weak"
assert main.score_title("How to tie a tie")["verdict"] == "Okay"
assert main.score_title("7 AI Tools That Actually Save You Hours (Free)")["verdict"] == "Strong"

# Timing: one Saturday 09:00 hit must not beat a steady Monday 17:00 slot.
fake_youtube(
    [("2026-01-03T09:00:00Z", 1_000_000)]
    + [(f"2026-01-{d}T17:00:00Z", 500) for d in ("05", "12", "19")]
    + [(f"2026-01-{d}T08:00:00Z", 100) for d in ("06", "13", "20")]
)
timing = main.best_time_to_post("@test")
assert (timing["best_day"], timing["best_hour_utc"]) == ("Mon", 17), timing
assert timing["by_day"]["Sat"] == {"median_views": 1_000_000, "videos": 1}

# Too few videos per slot: no answer rather than a guess.
fake_youtube([(f"2026-01-0{d}T0{d}:00:00Z", 100) for d in range(1, 6)])
timing = main.best_time_to_post("@test")
assert timing["best_day"] is None and timing["best_hour_utc"] is None

# Errors reach the caller with their reason...
fake_youtube([])
assert "no public videos" in error_from("find_outliers", {"channel": "@test"})
assert "video was not found" in error_from("video_comments", {"video": "aaaaaaaaaaa"})

# ...but unexpected crashes still hide their details.
main._any_credentials = lambda: 1 / 0
assert "division" not in error_from("find_outliers", {"channel": "@test"})

print("All tool checks passed.")

#!/usr/bin/env python3
"""Optional macOS LaunchAgent that reports lock state to pikm-agent (:8443/state).

Uses only the macOS standard library and ``ioreg`` (no third-party packages,
no Accessibility or Screen Recording permissions). Convenience indicator only:
because this runs on the Mac itself, treat it as informational, not a security
guarantee.
"""

import json
import os
import plistlib
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

POLL_SECONDS = 2.0
HEARTBEAT_SECONDS = 15.0
TIMEOUT_SECONDS = 5.0


def mac_lock_state() -> str:
    out = subprocess.check_output(["ioreg", "-n", "Root", "-d1", "-a"], timeout=3.0)
    users = plistlib.loads(out).get("IOConsoleUsers", [])
    on_console = any(u.get("kCGSSessionOnConsoleKey") is True for u in users)
    screen_locked = any(u.get("CGSSessionScreenIsLocked") is True for u in users)
    return "locked" if (not on_console or screen_locked) else "unlocked"


def post_state(url: str, token: str, state: str) -> None:
    req = urllib.request.Request(
        f"{url.rstrip('/')}/state",
        data=json.dumps({"state": state}).encode("ascii"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS):
        pass


def main() -> None:
    url = os.environ.get("PIKM_AGENT_URL", "").strip()
    token_path = Path(
        os.environ.get("PIKM_AGENT_TOKEN_FILE", "~/.config/pikm/agent-token")
    ).expanduser()
    if not url:
        print("Set PIKM_AGENT_URL (e.g. https://pi.tailnet.ts.net:8443).", file=sys.stderr)
        sys.exit(2)

    last_state: str | None = None
    last_sent = 0.0
    while True:
        try:
            state = mac_lock_state()
            now = time.monotonic()
            if state != last_state or (now - last_sent) >= HEARTBEAT_SECONDS:
                token = token_path.read_text(encoding="ascii").strip()
                if token:
                    post_state(url, token, state)
                    last_state = state
                    last_sent = now
        except (OSError, subprocess.SubprocessError, urllib.error.URLError, ValueError):
            pass
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

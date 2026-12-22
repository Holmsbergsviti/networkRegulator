"""netreg_attest.py -- a local consent/authorization log.

The "I own this network / authorized" checkbox in the Route, Cut-off, HTTPS and
print-capture windows is a CONSENT gate, not a technical control: it records
that the user affirmed ownership, it can't verify it. This module leaves a
local, timestamped, append-only record of each affirmation and the target it
was made against, so there's an audit trail of what was authorized and when.

Best-effort only: it never raises and never blocks the action.
"""
import os
import sys
import tempfile
import time


def _log_path() -> str:
    mac_logs = os.path.join(os.path.expanduser("~"), "Library", "Logs")
    if sys.platform == "darwin" and os.path.isdir(mac_logs):
        return os.path.join(mac_logs, "LanLens-attestations.log")
    return os.path.join(tempfile.gettempdir(), "lanlens-attestations.log")


def record(action: str, target: str) -> None:
    """Append one 'the user affirmed authorization' line. Never raises."""
    try:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        line = f"{ts}\t{action}\ttarget={target}\tauthorized=yes\n"
        fd = os.open(_log_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8", "replace"))
        finally:
            os.close(fd)
    except Exception:
        pass


def log_path() -> str:
    """Public path of the consent/activity log (for the viewer window)."""
    return _log_path()


_ACTION_LABELS = {
    "route": "Routed traffic via this Mac",
    "cut-off": "Cut off from the internet",
    "print-capture": "Inspected print traffic",
    "https-inspect": "Inspected HTTPS content",
}


def parse_log(text: str) -> list[dict]:
    """Parse the tab-separated log into entries, newest first. Pure, so it's
    unit-testable. Each entry: {ts, action, label, target, authorized}.
    Unparseable lines are skipped rather than raising."""
    entries = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ts, action = parts[0], parts[1]
        target = ""
        authorized = False
        for p in parts[2:]:
            if p.startswith("target="):
                target = p[len("target="):]
            elif p.startswith("authorized="):
                authorized = p[len("authorized="):].strip().lower() in ("yes", "true", "1")
        entries.append({
            "ts": ts,
            "action": action,
            "label": _ACTION_LABELS.get(action, action),
            "target": target,
            "authorized": authorized,
        })
    entries.reverse()  # newest first
    return entries


def read_entries() -> list[dict]:
    """Read and parse the activity log. Best-effort: [] if it can't be read."""
    try:
        with open(_log_path(), "r", encoding="utf-8", errors="replace") as f:
            return parse_log(f.read())
    except FileNotFoundError:
        return []
    except Exception:
        return []

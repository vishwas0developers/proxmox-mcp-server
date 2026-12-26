"""Audit log: one JSON line for every write tool call, including refused ones.

    PROXMOX_AUDIT_LOG=/var/log/proxmox-mcp/audit.jsonl   # or "stderr"
    PROXMOX_AUDIT_READS=true                             # log reads too (default: false)
    PROXMOX_AUDIT_KEEP_DAYS=30                           # daily files, deleted after 30 days

Each line has the time (UTC), who called (stdio, or the HTTP token's name) and over which
transport, the tool, its arguments with secrets redacted, the outcome (ok, error or refused),
the error, the task UPID and its result when there is one, and the duration in milliseconds.
The file is opened in append mode for each line, so log rotation needs no signal. Several server
processes can write to it: on Windows, where append mode alone loses lines, each write is locked.

With PROXMOX_AUDIT_KEEP_DAYS set, each UTC day gets its own file beside the named one
(audit.jsonl -> audit-2026-01-31.jsonl) and older ones are deleted, by the date in the name.
Nothing is renamed, so several server processes can share the folder.

Redacted: secret-looking fields, some tools' own secret fields, user:password in URLs, and
what send_vm_console_input types (only its length and the key names are kept).
Values masked in the arguments are also masked in the error text. Free text (description,
comment, ...) is logged as written.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from . import console

if sys.platform == "win32":
    import msvcrt

AUDIT_LOG = os.getenv("PROXMOX_AUDIT_LOG", "")
AUDIT_READS = os.getenv("PROXMOX_AUDIT_READS", "false").lower() == "true"

AUDIT_KEEP_DAYS: int | None = None  # set by server.py from PROXMOX_AUDIT_KEEP_DAYS

# The last alternative is for keys like encryption-key; public keys stay visible.
_SECRET = re.compile(
    r"pass|secret|token|private|api[_-]?key|^value$|cipassword|hmac|(?<!public)[_-]key$", re.I
)
_URL_CREDENTIALS = re.compile(r"""(?<=://)[^/?#\s"'<>]+(?=@)""")
_lock = threading.Lock()
_LOCK_BYTE = 1 << 40  # far past the end of any log, so the lock never blocks readers
_pruned: tuple[str, date] | None = None  # the log and day whose old files were last deleted

# Fields whose names don't look secret but carry secrets for these tools.
_TOOL_SECRETS: dict[str, frozenset[str]] = {
    "upload_node_custom_cert": frozenset({"key"}),  # TLS private key
    "set_node_subscription_key": frozenset({"key"}),  # subscription key
    "create_acme_plugin": frozenset({"data"}),  # DNS API credentials
    "update_acme_plugin": frozenset({"data"}),
    "setup_acme_cloudflare": frozenset({"data"}),  # its plugin write carries the Cloudflare token
    "create_webhook_endpoint": frozenset({"header", "body"}),  # may hold Authorization headers
    "vm_agent_exec": frozenset({"input-data", "args"}),  # stdin and arguments, often a password
    "add_tfa": frozenset({"totp", "challenge"}),
    "send_vm_console_input": frozenset({"text"}),  # a `text` outside steps, by mistake
    "create_user": frozenset({"keys"}),  # TFA keys
    "update_user": frozenset({"keys"}),
    "create_auth_domain": frozenset({"client-key"}),
    "create_container": frozenset({"env"}),  # KEY=value strings
}


def redact(value: Any, tool: str | None = None, masked: list[str] | None = None) -> Any:
    """Copy of `value` with secret-looking fields and URL credentials replaced by "***".

    With `tool`, that tool's own secret fields (see _TOOL_SECRETS) are replaced too.
    What was replaced is added to `masked`, for scrub().
    """
    extra = _TOOL_SECRETS.get(tool or "", frozenset())
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if tool == "send_vm_console_input" and k == "steps":
                out[k] = console.redact_steps(v, masked)
            elif tool == "dry_run" and k == "arguments":  # logged when dry_run is switched off
                out[k] = redact(v, str(value.get("tool")), masked)
            elif k in extra or _SECRET.search(str(k)):
                out[k] = "***"
                if masked is not None:
                    masked.extend(_strings(v))
            else:
                out[k] = redact(v, masked=masked)
        return out
    if isinstance(value, list):
        return [redact(v, masked=masked) for v in value]
    if isinstance(value, str):
        if masked is not None:
            for userinfo in _URL_CREDENTIALS.findall(value):
                masked.extend((userinfo, userinfo.partition(":")[2]))
        return _URL_CREDENTIALS.sub("***", value)
    return value


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def scrub(text: str, masked: list[str]) -> str:
    """`text` (an error) without the values masked in the same call's arguments."""
    values = [s.partition("=")[2] for s in masked]  # an env KEY=value may be echoed as its value
    for secret in sorted(masked + values, key=len, reverse=True):
        if len(secret) >= 4:  # shorter ones would blank ordinary words
            text = text.replace(secret, "***")
    return _URL_CREDENTIALS.sub("***", text)


def parse_keep_days(value: str | None) -> int | None:
    text = (value or "").strip()
    if not text:
        return None
    if not text.isdecimal() or int(text) < 1:
        raise ValueError(
            f"PROXMOX_AUDIT_KEEP_DAYS must be a positive whole number of days, not {value!r}"
        )
    return int(text)


def enabled() -> bool:
    return bool(AUDIT_LOG)


def record(entry: dict[str, Any], path: str | None = None) -> None:
    """Append one entry. Never raises: a broken audit log must not break tool calls."""
    global _pruned
    target = AUDIT_LOG if path is None else path
    if not target:
        return
    now = datetime.now(timezone.utc)
    line = json.dumps(
        {"ts": now.isoformat(timespec="milliseconds"), **entry},
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    try:
        with _lock:
            if target == "stderr":
                print(line, file=sys.stderr, flush=True)
                return
            if AUDIT_KEEP_DAYS:
                log, today = Path(target), now.date()
                if _pruned != (target, today):
                    _prune(log, today, AUDIT_KEEP_DAYS)
                    _pruned = (target, today)
                target = str(log.with_name(f"{log.stem}-{today}{log.suffix}"))
            _append(target, (line + "\n").encode("utf-8"))
    except (OSError, ValueError) as e:  # ValueError: a lone surrogate can't be encoded
        print(f"Audit log write failed ({target}): {e}", file=sys.stderr)


def _append(path: str, data: bytes) -> None:
    """Append `data` with one unbuffered write, whole even with other processes appending."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o666)
    try:
        if sys.platform != "win32":
            os.write(fd, data)  # POSIX O_APPEND needs no lock
            return
        locked = _lock_file(fd)  # Windows emulates append as seek-then-write
        try:
            os.lseek(fd, 0, os.SEEK_END)
            os.write(fd, data)
        finally:
            if locked:
                os.lseek(fd, _LOCK_BYTE, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


if sys.platform == "win32":

    def _lock_file(fd: int) -> bool:
        """Lock _LOCK_BYTE, waiting up to 2 s. False: write anyway."""
        deadline = time.monotonic() + 2
        while True:
            os.lseek(fd, _LOCK_BYTE, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # LK_LOCK would retry only once a second
                return True
            except OSError:
                if time.monotonic() > deadline:
                    return False
                time.sleep(0.001)


def _prune(log: Path, today: date, keep: int) -> None:
    """Delete this log's daily files dated more than `keep` days before today."""
    name = re.compile(
        re.escape(log.stem) + r"-([0-9]{4}-[0-9]{2}-[0-9]{2})" + re.escape(log.suffix)
    )
    try:
        siblings = list(log.parent.iterdir())
    except OSError:
        return
    for sibling in siblings:
        match = name.fullmatch(sibling.name)
        if not match:
            continue
        try:
            if (today - date.fromisoformat(match[1])).days > keep and sibling.is_file():
                sibling.unlink()
        except (OSError, ValueError):  # gone or locked (another process), or not a real date
            pass

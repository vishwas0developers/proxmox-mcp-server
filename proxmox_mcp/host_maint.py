"""Host maintenance the Proxmox API can't do (installing updates), over a restricted SSH key.

On the host, the key's forced command runs only /usr/local/sbin/host-maint, which accepts one word:
check, status, update, restart or attach-ssd2. It exits 0 (ok), 2 (unknown command), 3
(precondition not met, reason in the output) or 1 (failure); ssh itself uses 255. The word sent is
a constant from the lists below, never caller text, and no shell is involved on this side.

    PROXMOX_MAINT_SSH_KEY   Private key file. Unset: both tools are hidden and refused
    PROXMOX_MAINT_SSH_HOST  Host to connect to (default: the host part of PROXMOX_HOST)
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import sys
from typing import Any

from . import client as client_mod
from . import dryrun, gates

SSH_KEY = os.getenv("PROXMOX_MAINT_SSH_KEY", "")
SSH_HOST = os.getenv("PROXMOX_MAINT_SSH_HOST", "")
WINDOWS_SSH = r"C:\Windows\System32\OpenSSH\ssh.exe"

# Tool name -> the actions it may send.
ACTIONS = {
    "get_host_maintenance_status": ("status", "check"),
    "run_host_maintenance": ("update", "restart", "attach-ssd2"),
}
NAMES = frozenset(ACTIONS)
TIMEOUT, APT_TIMEOUT = 30.0, 180.0  # check and update run apt on the host
MAX_OUTPUT = 16_000  # bytes kept of stdout, and of stderr

_EXIT = {1: "failed", 2: "refused the command (unknown to host-maint)", 3: "precondition not met"}


class HostMaintError(RuntimeError):
    """A failed run. `output` is host-written text: the server returns it marked as untrusted."""

    def __init__(self, message: str, host: str, exit_code: int | None, output: str = "") -> None:
        super().__init__(message)
        self.host, self.exit_code, self.output = host, exit_code, output


def hidden() -> frozenset[str]:
    """The tools to leave out when no key is configured."""
    return frozenset() if SSH_KEY else NAMES


def _host() -> str:
    host = SSH_HOST
    if not host:
        host = client_mod.PROXMOX_HOST
        if host.startswith("["):
            host = host[1:].partition("]")[0]
        elif host.count(":") == 1:
            host = host.partition(":")[0]
    if not host:
        raise ValueError("Set PROXMOX_MAINT_SSH_HOST (or PROXMOX_HOST) for host maintenance")
    # A leading "-" would read as an ssh option, and "@" would replace the user.
    if host.startswith("-") or not re.fullmatch(r"[^\s@]+", host):
        raise ValueError(f"Refusing SSH host {host!r}: check PROXMOX_MAINT_SSH_HOST")
    return host


def command(ssh: str, host: str, action: str) -> list[str]:
    options = (
        "IdentitiesOnly=yes",
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "ConnectTimeout=15",
        "ServerAliveInterval=5",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
    )
    argv = [ssh, "-i", SSH_KEY]
    for option in options:
        argv += ["-o", option]
    return [*argv, "-T", "-p", "22", "--", f"root@{host}", action]


async def _read(stream: asyncio.StreamReader, buf: bytearray) -> None:
    while chunk := await stream.read(4096):
        buf.extend(chunk[: MAX_OUTPUT + 1 - len(buf)])  # keep draining, keep no more


def _env() -> dict[str, str] | None:
    """The environment for ssh; None inherits it unchanged."""
    # Windows OpenSSH exits 255 silently without PROGRAMDATA, which MCP's stdio_client drops.
    if sys.platform != "win32" or "PROGRAMDATA" in os.environ:
        return None
    return {**os.environ, "PROGRAMDATA": os.environ.get("SYSTEMDRIVE", "C:") + r"\ProgramData"}


async def _ssh(argv: list[str], timeout: float) -> tuple[int | None, bytearray, bytearray]:
    """Exit code (None: timed out and killed), stdout and stderr."""
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_env(),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert proc.stdout and proc.stderr
    out, err = bytearray(), bytearray()
    try:
        await asyncio.wait_for(
            asyncio.gather(_read(proc.stdout, out), _read(proc.stderr, err), proc.wait()), timeout
        )
    except asyncio.TimeoutError:  # not the builtin TimeoutError before Python 3.11
        return None, out, err
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return proc.returncode, out, err


def _text(buf: bytearray) -> str:
    text = bytes(buf[:MAX_OUTPUT]).decode("utf-8", "replace").strip()
    # ssh names the key in some of its messages; the path stays out of results.
    for path in (SSH_KEY, SSH_KEY.replace("\\", "/")):
        text = text.replace(path, "<key>")
    return text


async def run(client: Any, tool: str, action: Any) -> dict[str, Any]:
    if action not in ACTIONS[tool]:
        raise ValueError(f"{tool}: action must be one of {', '.join(ACTIONS[tool])}")
    if tool == "run_host_maintenance":
        gates.check_request("SSH", f"/host-maint/{action}")
        if client_mod.PROXMOX_READ_ONLY:
            raise PermissionError(f"PROXMOX_READ_ONLY: refusing host maintenance {action}")
    if not SSH_KEY:
        raise ValueError("Host maintenance is off: set PROXMOX_MAINT_SSH_KEY")
    host = _host()
    if isinstance(client, dryrun.DryRunClient):
        planned: dict[str, Any] = await client.ssh(host, action)
        return planned
    if not os.path.isfile(SSH_KEY):
        raise HostMaintError(f"SSH key file not found: {SSH_KEY}", host, None)
    ssh = WINDOWS_SSH if os.path.isfile(WINDOWS_SSH) else shutil.which("ssh")
    if not ssh:
        raise HostMaintError("No ssh client found: install the OpenSSH client", host, None)

    timeout = APT_TIMEOUT if action in ("check", "update") else TIMEOUT
    code, out, err = await _ssh(command(ssh, host, action), timeout)
    stdout, stderr = _text(out), _text(err)
    dropped = action == "restart" and code in (None, 255) and re.search(r"\brestarting\b", stdout)
    if code == 0 or dropped:
        data: dict[str, Any] = {
            "action": action,
            "host": host,
            "exit_code": code,
            "out-data": stdout,
        }
        if stderr and not dropped:
            data["err-data"] = stderr
        if len(out) > MAX_OUTPUT:
            data["truncated"] = True
        if dropped:
            data["note"] = "The connection dropped after the host answered 'restarting'."
        return {"data": data}

    output = "\n".join(filter(None, (stdout, stderr)))
    what = f"host-maint {action} on {host}"
    if code is None:
        maybe = (
            ""
            if action in ("status", "check")
            else " It may still have taken effect: check status."
        )
        raise HostMaintError(f"{what} timed out after {timeout:g} s.{maybe}", host, None, output)
    if code == 255:
        if re.search(r"Host key verification failed|HOST IDENTIFICATION HAS CHANGED", stderr):
            raise HostMaintError(
                f"{what}: the host key is unknown or changed. Verify its fingerprint and add it "
                "to known_hosts",
                host,
                code,
            )
        if "Permission denied" in stderr:
            raise HostMaintError(
                f"{what}: permission denied. Is the public key installed on the host (and the "
                "private key file readable only by you)?",
                host,
                code,
            )
        hint = "" if output else ": ssh gave no message"
        if re.search(r"Connection reset|kex_exchange_identification", stderr):
            hint = (
                ": the host may be blocking this address for a short time after failed logins "
                "(OpenSSH PerSourcePenalties), wait a minute and try again"
            )
        raise HostMaintError(f"{what}: ssh failed (exit 255){hint}", host, code, output)
    raise HostMaintError(f"{what}: {_EXIT.get(code, 'failed')} (exit {code})", host, code, output)

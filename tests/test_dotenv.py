""".env settings are loaded before any module reads its configuration, unless PROXMOX_DOTENV=0."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

# Runs in a fresh interpreter so the import-time settings are read anew.
# load_dotenv is stubbed to set PROXMOX_HOST, standing in for a .env file.
SCRIPT = """
import os
import dotenv

def fake_load_dotenv(*args, **kwargs):
    os.environ["PROXMOX_HOST"] = "from-dotenv"
    return True

dotenv.load_dotenv = fake_load_dotenv

import proxmox_mcp.server
from proxmox_mcp import client
print(client.PROXMOX_HOST)
"""


def test_dotenv_loaded_before_config_is_read():
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_")}
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT], env=env, capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "from-dotenv"


# Replace load_dotenv before the package imports it, and report whether it was called.
PROBE = """
import dotenv, sys
dotenv.load_dotenv = lambda *a, **k: sys.exit(42)
import proxmox_mcp.client
"""


@pytest.mark.parametrize(
    "value, loads", [(None, True), ("1", True), ("0", False), ("off", False), ("False", False)]
)
def test_proxmox_dotenv_switch(value, loads):
    env = {k: v for k, v in os.environ.items() if k != "PROXMOX_DOTENV"}
    if value is not None:
        env["PROXMOX_DOTENV"] = value
    assert subprocess.run([sys.executable, "-c", PROBE], env=env).returncode == (42 if loads else 0)


# Settings that only the (stubbed) .env holds; every module that reads one must see it.
ALL_SETTINGS = """
import os, sys
import dotenv

def fake_load_dotenv(*args, **kwargs):
    os.environ.update(
        PROXMOX_HOST="pve.test", PROXMOX_NO_DELETE="true", PROXMOX_NO_GUEST_EXEC="true",
        PROXMOX_NO_SECRETS="true", PROXMOX_NO_POWER="true", PROXMOX_AUDIT_LOG="from-dotenv.jsonl",
        PROXMOX_AUDIT_READS="true", PROXMOX_WAIT_TIMEOUT="12",
    )
    return True

dotenv.load_dotenv = fake_load_dotenv

__import__(sys.argv[1])
from proxmox_mcp import audit, gates, server, tasks

assert set(gates.ENABLED) == set(gates.GATES) and len(gates.GATES) == 4, gates.ENABLED
assert "delete_vm" not in server.TOOL_MODULE
assert audit.AUDIT_LOG == "from-dotenv.jsonl" and audit.AUDIT_READS is True
assert tasks.DEFAULT_TIMEOUT == 12
"""


@pytest.mark.parametrize("entrypoint", ["proxmox_mcp.server", "proxmox_mcp.server_http"])
def test_every_setting_in_dotenv_is_seen(entrypoint):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_")}
    result = subprocess.run(
        [sys.executable, "-c", ALL_SETTINGS, entrypoint], env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def test_dotenv_path_is_the_package_folders_under_python_m(tmp_path):
    """`python -m` from another folder must not pick up that folder's .env."""
    (tmp_path / ".env").write_text("")
    (tmp_path / "sitecustomize.py").write_text(
        "import dotenv, sys\ndotenv.load_dotenv = lambda path, *a, **k: print(path) or sys.exit(0)\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "PROXMOX_DOTENV"}
    root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = os.pathsep.join([str(tmp_path), str(root)])
    result = subprocess.run(
        [sys.executable, "-m", "proxmox_mcp.bundle"], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    loaded = Path(result.stdout.strip() or "nothing")
    assert loaded.name == ".env", result.stderr
    assert loaded.parent in (root / "proxmox_mcp", root, *root.parents) and loaded.parent != tmp_path

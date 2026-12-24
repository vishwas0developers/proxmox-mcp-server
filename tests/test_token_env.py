"""PROXMOX_TOKEN_ID / PROXMOX_TOKEN_SECRET, with PROXMOX_TOKEN_NAME / PROXMOX_TOKEN_VALUE as the
legacy fallback. The settings are read at import, so each case runs in a fresh interpreter."""

import os
import subprocess
import sys

import httpx
import pytest

from proxmox_mcp import client as client_mod

SECRET = "s3cret-0000-1111"
NEW = {"PROXMOX_TOKEN_ID": "mcp", "PROXMOX_TOKEN_SECRET": SECRET}
LEGACY = {"PROXMOX_TOKEN_NAME": "old", "PROXMOX_TOKEN_VALUE": "old-value"}

SCRIPT = """
import asyncio
from proxmox_mcp import client

client._validate_config()
c = client.ProxmoxClient()
asyncio.run(c.authenticate())
print(c.token)
"""

# Stands in for the server's .env lookup, reading the file named in DOTENV_FILE instead.
DOTENV_SCRIPT = """
import os
import dotenv

real = dotenv.load_dotenv
dotenv.load_dotenv = lambda *a, **k: real(os.environ["DOTENV_FILE"])
""" + SCRIPT


def start(settings, script=SCRIPT, dotenv="0"):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_")}
    env.update(PROXMOX_DOTENV=dotenv, PROXMOX_HOST="pve.test", PROXMOX_USER="mcp@pve")
    env.update(PROXMOX_INSECURE_TLS="true", PYTHONIOENCODING="utf-8")
    env.update(settings)
    return subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, encoding="utf-8"
    )


def header(settings):
    result = start(settings)
    assert result.returncode == 0, result.stderr
    assert SECRET not in result.stderr
    return result.stdout.strip()


@pytest.mark.parametrize("token_id", ["mcp", "mcp@pve!mcp"])
def test_full_id_and_bare_name_give_the_same_header(token_id):
    settings = {"PROXMOX_TOKEN_ID": token_id, "PROXMOX_TOKEN_SECRET": SECRET}
    assert header(settings) == f"PVEAPIToken=mcp@pve!mcp={SECRET}"


def test_new_pair_wins_over_legacy():
    assert header({**LEGACY, **NEW}) == f"PVEAPIToken=mcp@pve!mcp={SECRET}"


def test_legacy_pair_alone_still_works():
    assert header(LEGACY) == "PVEAPIToken=mcp@pve!old=old-value"


@pytest.mark.parametrize(
    "settings, message",
    [
        ({}, "PROXMOX_TOKEN_ID+PROXMOX_TOKEN_SECRET"),
        ({"PROXMOX_TOKEN_ID": "", "PROXMOX_TOKEN_SECRET": ""}, "must be set"),
        ({**LEGACY, "PROXMOX_TOKEN_ID": "mcp"}, "must be set"),
        ({**LEGACY, "PROXMOX_TOKEN_ID": "mcp", "PROXMOX_TOKEN_SECRET": ""}, "must be set"),
        ({**LEGACY, "PROXMOX_TOKEN_SECRET": SECRET}, "must be set"),
        ({**NEW, "PROXMOX_TOKEN_ID": "root@pam!mcp"}, "belongs to the user 'root@pam'"),
        ({**NEW, "PROXMOX_TOKEN_ID": "mcp@pve"}, "no token name"),
        ({**NEW, "PROXMOX_TOKEN_ID": f"mcp@pve!mcp={SECRET}"}, "contains '='"),
    ],
)
def test_bad_credentials_stop_the_server(settings, message):
    result = start(settings)
    assert result.returncode == 1 and message in result.stderr, result.stderr
    assert SECRET not in result.stderr


def test_a_restart_reads_the_env_file_again(tmp_path):
    env_file = tmp_path / ".env"
    for secret in ("first", SECRET):
        env_file.write_text(f"PROXMOX_TOKEN_ID=mcp@pve!mcp\nPROXMOX_TOKEN_SECRET={secret}\n")
        result = start({"DOTENV_FILE": str(env_file)}, DOTENV_SCRIPT, dotenv="1")
        assert result.stdout.strip() == f"PVEAPIToken=mcp@pve!mcp={secret}", result.stderr
        assert secret not in result.stderr


def token_client(monkeypatch, handler):
    for name, value in {
        "PROXMOX_HOST": "pve.test",
        "PROXMOX_USER": "mcp@pve",
        "PROXMOX_TOKEN_NAME": "mcp",
        "PROXMOX_TOKEN_VALUE": SECRET,
    }.items():
        monkeypatch.setattr(client_mod, name, value)
    c = client_mod.ProxmoxClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return c


async def test_a_rejected_token_is_a_clean_401_without_the_secret(monkeypatch, capsys):
    c = token_client(monkeypatch, lambda request: httpx.Response(401, json={"data": None}))
    await c.authenticate()
    with pytest.raises(httpx.HTTPStatusError, match="401 Unauthorized") as error:
        await c.get("/nodes")
    assert SECRET not in str(error.value) + capsys.readouterr().err


async def test_the_same_client_recovers_after_a_network_failure(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request.headers["authorization"])
        if len(calls) == 1:
            raise httpx.ConnectError("No route to host")
        return httpx.Response(200, json={"data": "ok"})

    c = token_client(monkeypatch, handler)
    await c.authenticate()
    with pytest.raises(ConnectionError) as error:
        await c.get("/nodes")
    assert SECRET not in str(error.value)
    assert (await c.get("/nodes"))["data"] == "ok"
    assert calls == [f"PVEAPIToken=mcp@pve!mcp={SECRET}"] * 2

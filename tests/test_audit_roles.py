"""Per-token roles over HTTP, and the audit log."""

import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from proxmox_mcp import audit, auth, server, server_http

ADMIN = "a" * 32
READER = "r" * 32
OPERATOR = "o" * 32
UPID = "UPID:pve:0003A1B2:01C9D3E4:6720F0A1:qmstart:101:root@pam:"
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


# --- token parsing ---


def test_load_principals_from_env_file_and_legacy(tmp_path):
    f = tmp_path / "tokens"
    f.write_text(f"# comment\ngrafana read {READER}\n\n")
    ps = auth.load_principals(f"ci:operator:{OPERATOR}", str(f), ADMIN)
    assert [(p.name, p.role) for p in ps] == [("default", "admin"), ("ci", "operator"), ("grafana", "read")]
    assert READER not in repr(ps)


@pytest.mark.parametrize(
    "tokens,match",
    [
        ("ci:operator", "name:role:token"),
        (f"ci:root:{ADMIN}", "role 'root'"),
        ("ci:admin:short", "at least 16"),
        (f"bad name:admin:{ADMIN}", "token name"),
        (f"a:admin:{ADMIN},a:read:{READER}", "Duplicate token name"),
        (f"a:admin:{ADMIN},b:read:{ADMIN}", "same token value"),
    ],
)
def test_bad_token_config(tokens, match):
    with pytest.raises(ValueError, match=match):
        auth.load_principals(tokens)


def test_authenticate():
    ps = auth.load_principals(f"ops:admin:{ADMIN},grafana:read:{READER}")
    assert auth.authenticate(f"Bearer {READER}".encode(), ps).name == "grafana"
    assert auth.authenticate(b"Bearer nope", ps) is None
    assert auth.authenticate(READER.encode(), ps) is None


def test_roles():
    assert auth.allows("read", "list_vms") and not auth.allows("read", "start_vm")
    assert auth.allows("operator", "start_vm") and not auth.allows("operator", "delete_vm")
    assert auth.allows("admin", "delete_vm")


# --- audit ---


def test_redact():
    args = {"userid": "bob@pve", "password": "x", "ci": {"cipassword": "y"}, "list": [{"api_key": "z"}]}
    assert audit.redact(args) == {"userid": "bob@pve", "password": "***", "ci": {"cipassword": "***"}, "list": [{"api_key": "***"}]}


@pytest.mark.parametrize(
    "tool,field",
    [
        ("upload_node_custom_cert", "key"),
        ("create_acme_plugin", "data"),
        ("update_acme_plugin", "data"),
        ("create_webhook_endpoint", "header"),
        ("vm_agent_exec", "input-data"),
    ],
)
def test_redact_tool_secret_fields(tool, field):
    assert audit.redact({field: "s3cret", "node": "pve"}, tool) == {field: "***", "node": "pve"}


def test_redact_tool_fields_only_for_that_tool():
    assert audit.redact({"data": "127.0.0.1 localhost"}, "set_node_hosts") == {"data": "127.0.0.1 localhost"}


def test_record_appends_json_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit.record({"tool": "start_vm"}, str(path))
    audit.record({"tool": "stop_vm"}, str(path))
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [entry["tool"] for entry in lines] == ["start_vm", "stop_vm"]
    assert lines[0]["ts"].endswith("+00:00")


def test_record_never_raises(tmp_path, capsys):
    audit.record({"tool": "x"}, str(tmp_path / "missing-dir" / "audit.jsonl"))
    assert "Audit log write failed" in capsys.readouterr().err


# --- rotation and retention ---


def dated(days_ago, stem="audit", suffix=".jsonl"):
    return f"{stem}-{datetime.now(timezone.utc).date() - timedelta(days=days_ago)}{suffix}"


def test_keep_days_writes_a_daily_file_and_deletes_only_old_ones(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_KEEP_DAYS", 7)
    old = [dated(8), dated(400)]
    kept = [
        dated(7),
        dated(1),
        "audit.jsonl",
        "audit-2000-13-45.jsonl",  # not a date
        "audit-2000-01-01.jsonl.bak",
        "audit-2000-01-01.log",
        "audit-extra-2000-01-01.jsonl",
        "xaudit-2000-01-01.jsonl",
        "notes.txt",
    ]
    for name in old + kept:
        (tmp_path / name).write_text("x")
    (tmp_path / "audit-2000-01-01.jsonl").mkdir()
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "audit-2000-01-01.jsonl").write_text("x")

    audit.record({"tool": "start_vm"}, str(tmp_path / "audit.jsonl"))

    names = {p.name for p in tmp_path.iterdir()}
    assert names == {*kept, dated(0), "audit-2000-01-01.jsonl", "sub"}
    assert (tmp_path / "sub" / "audit-2000-01-01.jsonl").exists()
    assert json.loads((tmp_path / dated(0)).read_text())["tool"] == "start_vm"
    assert (tmp_path / "audit.jsonl").read_text() == "x"

    (tmp_path / dated(9)).write_text("x")
    audit.record({"tool": "stop_vm"}, str(tmp_path / "audit.jsonl"))  # same day: no second sweep
    assert (tmp_path / dated(9)).exists()


def test_without_keep_days_one_file_and_nothing_deleted(tmp_path):
    assert audit.AUDIT_KEEP_DAYS is None
    (tmp_path / dated(400)).write_text("x")
    audit.record({"tool": "start_vm"}, str(tmp_path / "audit.jsonl"))
    assert {p.name for p in tmp_path.iterdir()} == {"audit.jsonl", dated(400)}


def test_record_survives_a_failing_delete(tmp_path, monkeypatch):
    def locked(self, missing_ok=False):
        raise PermissionError("in use")

    monkeypatch.setattr(audit, "AUDIT_KEEP_DAYS", 1)
    (tmp_path / dated(5)).write_text("x")
    monkeypatch.setattr(Path, "unlink", locked)
    audit.record({"tool": "start_vm"}, str(tmp_path / "audit.jsonl"))
    assert (tmp_path / dated(5)).exists() and (tmp_path / dated(0)).exists()


def test_concurrent_threads_write_whole_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_KEEP_DAYS", 1)
    log = str(tmp_path / "audit.jsonl")

    def write():
        for _ in range(50):
            audit.record({"tool": "x", "pad": "p" * 20000}, log)

    threads = [threading.Thread(target=write) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = (tmp_path / dated(0)).read_text().splitlines()
    assert len(lines) == 200 and all(json.loads(line)["tool"] == "x" for line in lines)


def test_concurrent_processes_lose_no_lines(tmp_path):
    log = tmp_path / "audit.jsonl"
    script = (
        "import sys\nfrom proxmox_mcp import audit\n"
        "for i in range(200): audit.record({'p': sys.argv[2], 'i': i, 'pad': 'x' * 2000}, sys.argv[1])"
    )
    env = {**os.environ, "PROXMOX_DOTENV": "0"}
    procs = [subprocess.Popen([sys.executable, "-c", script, str(log), str(p)], env=env) for p in range(4)]
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0, 0]
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert len({(e["p"], e["i"]) for e in entries}) == len(entries) == 800


def test_record_writes_when_the_lock_fails(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("Windows lock")
    monkeypatch.setattr(audit, "_lock_file", lambda fd: False)
    audit.record({"tool": "x"}, str(tmp_path / "audit.jsonl"))
    assert json.loads((tmp_path / "audit.jsonl").read_text())["tool"] == "x"


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "week", "\u00b2"])
def test_bad_keep_days(value):
    with pytest.raises(ValueError, match="PROXMOX_AUDIT_KEEP_DAYS"):
        audit.parse_keep_days(value)


def test_keep_days_unset_or_valid():
    assert audit.parse_keep_days(None) is None and audit.parse_keep_days(" ") is None
    assert audit.parse_keep_days("30") == 30


@pytest.mark.parametrize("value,code", [("soon", 1), ("14", 0)])
def test_keep_days_at_startup(value, code):
    env = {**os.environ, "PROXMOX_DOTENV": "0", "PROXMOX_HOST": "pve.test"}
    env.update(PROXMOX_AUDIT_KEEP_DAYS=value, PROXMOX_AUDIT_LOG="audit.jsonl", PYTHONIOENCODING="utf-8")
    script = "from proxmox_mcp import server; print(server.startup_summary())"
    r = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == code, r.stderr
    if code:
        assert "Error: PROXMOX_AUDIT_KEEP_DAYS" in r.stderr and "Traceback" not in r.stderr
    else:
        assert "kept 14 days" in r.stdout


# --- through the server ---


class FakeProxmox:
    def __init__(self):
        self.calls = []

    async def authenticate(self):
        pass

    async def close(self):
        pass

    async def get(self, path, params=None):
        self.calls.append(("GET", path))
        return {"data": []}

    async def post(self, path, data=None):
        self.calls.append(("POST", path))
        return {"data": UPID}

    put = post
    delete = post


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeProxmox()
    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(server, "proxmox", fake)
    monkeypatch.setattr(server_http, "proxmox", fake)
    monkeypatch.setattr(server, "PROTECTED", frozenset({100}))
    monkeypatch.setattr(audit, "AUDIT_LOG", str(log))
    monkeypatch.setattr(audit, "AUDIT_READS", False)
    return fake, log


def audit_lines(log):
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


async def test_stdio_calls_are_audited(env):
    fake, log = env
    await server.call_tool("start_vm", {"node": "pve", "vmid": 101})
    await server.call_tool("delete_vm", {"node": "pve", "vmid": 100})  # protected
    await server.call_tool("list_vms", {"node": "pve"})  # a read: not logged
    ok, refused = audit_lines(log)
    assert ok["who"] == "stdio" and ok["outcome"] == "ok" and ok["upid"] == UPID
    assert refused["outcome"] == "refused" and "protected" in refused["error"]
    assert isinstance(ok["ms"], int)


async def test_reads_are_audited_when_asked(env, monkeypatch):
    fake, log = env
    monkeypatch.setattr(audit, "AUDIT_READS", True)
    await server.call_tool("list_vms", {"node": "pve"})
    assert audit_lines(log)[0]["tool"] == "list_vms"


async def test_audit_redacts_secrets(env):
    fake, log = env
    await server.call_tool("change_user_password", {"userid": "bob@pve", "password": "hunter2hunter2"})
    entry = audit_lines(log)[0]
    assert entry["args"] == {"userid": "bob@pve", "password": "***"}
    assert "hunter2" not in log.read_text()


async def test_audit_redacts_private_key(env):
    fake, log = env
    pem = "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----"
    await server.call_tool("upload_node_custom_cert", {"node": "pve", "certificates": "CERT", "key": pem})
    assert audit_lines(log)[0]["args"]["key"] == "***"
    assert "BEGIN PRIVATE KEY" not in log.read_text()


def session(client, token):
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
    }
    h = {**ACCEPT, "Authorization": f"Bearer {token}"}
    r = client.post("/mcp", headers=h, json=init)
    h = {**h, "mcp-session-id": r.headers["mcp-session-id"], "mcp-protocol-version": "2025-06-18"}
    client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    return h


def rpc(client, h, method, params=None, id_=2):
    r = client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}})
    data = [line[5:] for line in r.text.splitlines() if line.startswith("data:")]
    return json.loads(data[-1]) if data else r.json()


def test_roles_over_http(env):
    fake, log = env
    principals = auth.load_principals(f"ops:admin:{ADMIN},grafana:read:{READER},ci:operator:{OPERATOR}")
    with TestClient(server_http.build_asgi_app("0.0.0.0", principals=principals)) as client:
        counts = {}
        for name, token in (("ops", ADMIN), ("grafana", READER), ("ci", OPERATOR)):
            h = session(client, token)
            tools = {t["name"] for t in rpc(client, h, "tools/list")["result"]["tools"]}
            counts[name] = tools
        assert counts["ops"] == {t.name for t in server.ALL_TOOLS}
        assert counts["grafana"] == {t.name for t in server.ALL_TOOLS if auth.allows("read", t.name)}
        assert "start_vm" in counts["ci"] and "delete_vm" not in counts["ci"]

        h = session(client, READER)
        result = rpc(client, h, "tools/call", {"name": "start_vm", "arguments": {"node": "pve", "vmid": 101}})
        assert "not allowed for grafana (role: read)" in result["result"]["content"][0]["text"]
        assert ("POST", "/nodes/pve/qemu/101/status/start") not in fake.calls

        h = session(client, OPERATOR)
        rpc(client, h, "tools/call", {"name": "start_vm", "arguments": {"node": "pve", "vmid": 101}})
    entries = audit_lines(log)
    assert [(e["who"], e["via"], e["outcome"]) for e in entries] == [("grafana", "http", "refused"), ("ci", "http", "ok")]


S3 = "s3cret-value"


@pytest.mark.parametrize(
    "tool,args,field",
    [
        ("add_tfa", {"userid": "bob@pve", "type": "totp", "totp": S3}, "totp"),
        ("add_tfa", {"userid": "bob@pve", "type": "u2f", "challenge": S3}, "challenge"),
        ("create_user", {"userid": "bob@pve", "keys": S3}, "keys"),
        ("update_user", {"userid": "bob@pve", "keys": S3}, "keys"),
        ("create_auth_domain", {"realm": "oid", "type": "openid", "client-key": S3}, "client-key"),
        ("create_container", {"node": "pve", "vmid": 101, "ostemplate": "local:vztmpl/x", "env": [f"A={S3}"]}, "env"),
        ("vm_agent_exec", {"node": "pve", "vmid": 101, "command": "login", "args": ["-p", S3]}, "args"),
        ("create_webhook_endpoint", {"name": "w", "url": "http://h", "method": "POST", "body": S3}, "body"),
        ("create_storage", {"storage": "s", "type": "pbs", "encryption-key": S3}, "encryption-key"),
    ],
)
async def test_new_secret_fields_are_masked(env, tool, args, field):
    fake, log = env
    result = await server.call_tool(tool, {**args, "dry_run": True})
    entry = audit_lines(log)[0]
    assert entry["args"][field] == "***"
    assert S3 not in log.read_text()
    assert [c for c in fake.calls if c[0] != "GET"] == []
    if not result.is_error:  # the preview the client gets is masked too
        assert entry["outcome"] == "dry_run"


def test_url_credentials_are_masked_and_public_keys_are_not():
    args = {
        "http_proxy": "http://bob:hunter2@proxy:3128",
        "list": ["https://tok@h/x?a=1", "http://u:p@ss@h"],
        "url": "https://example.com/a@b",
        "description": "mail bob@example.com",
        "ssh-public-keys": "ssh-ed25519 AAAA a@b",
        "ssh_public_keys": "ssh-ed25519 AAAA",
        "sshkeys": "ssh-ed25519 AAAA",
        "master_key": "k",
        "hmac": "h",
    }
    assert audit.redact(args) == {
        **args,
        "http_proxy": "http://***@proxy:3128",
        "list": ["https://***@h/x?a=1", "http://***@h"],
        "master_key": "***",
        "hmac": "***",
    }


async def test_error_is_scrubbed_in_the_log_only(env, monkeypatch):
    fake, log = env

    async def echo(path, data=None):
        raise RuntimeError("bad hunter2hunter2, proxy http://bob:pr0xypass@h, pr0xypass, nested-one, pve")

    monkeypatch.setattr(fake, "put", echo)
    monkeypatch.setattr(fake, "post", echo)
    result = await server.call_tool("change_user_password", {"userid": "bob@pve", "password": "hunter2hunter2"})
    assert "hunter2hunter2" in result.content[0].text  # the client's text is unchanged
    await server.call_tool(
        "set_cluster_options", {"http_proxy": "http://bob:pr0xypass@h", "api_key": {"k": ["nested-one", "pve"]}}
    )
    first, second = audit_lines(log)
    assert first["error"].startswith("bad ***, proxy http://***@h")
    assert "hunter2" not in first["error"]
    assert "pr0xypass" not in json.dumps(second) and "nested-one" not in json.dumps(second)


def test_scrub_masks_the_value_of_an_env_pair():
    masked: list[str] = []
    audit.redact({"env": ["DB_PASSWORD=hunter2hunter2", "A=1"]}, "create_container", masked)
    assert audit.scrub("bad value hunter2hunter2 (1)", masked) == "bad value *** (1)"


def test_scrub_keeps_short_words():
    assert audit.scrub("pve said abcd", ["pve", "abcd"]) == "pve said ***"


async def test_dry_run_entry(env):
    fake, log = env
    await server.call_tool("dry_run", {"tool": "start_vm", "arguments": {"node": "pve", "vmid": 101}})
    entry = audit_lines(log)[0]
    assert entry["ts"] and entry["tool"] == "start_vm" and entry["outcome"] == "dry_run"
    assert entry["args"] == {"node": "pve", "vmid": 101, "dry_run": True}

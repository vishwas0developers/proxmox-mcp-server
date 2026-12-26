"""get_vm_screenshot and send_vm_console_input, against a fake vncwebsocket on 127.0.0.1."""

import asyncio
import base64
import hashlib
import json
import ssl
import struct
import zlib

import pytest
from test_tls_pin import PROXY_VARS, _self_signed

from proxmox_mcp import audit, auth, console, gates, registry, server
from proxmox_mcp import client as client_mod

TICKET, PASSWORD, TOKEN = "PVEVNC:SECRETTICKET", "vncpw123", "PVEAPIToken=u@pve!t=topsecrettoken"
VM = {"node": "pve01", "vmid": 108}
CHALLENGE = bytes(range(16))


class FakeConsole:
    """A TLS server that answers the WebSocket upgrade and speaks RFB inside it."""

    def __init__(self):
        self.raw = b""  # every byte of the HTTP request
        self.keys = []  # (down, keysym)
        self.pongs = []
        self.size = (4, 2)
        self.resize_to = None
        self.fail_auth = self.silent = self.close_frame = self.ping = False
        self.fragment = False
        self.screen_size = None  # what ServerInit claims, if not self.size
        self.writers = []
        self.closed = asyncio.Event()

    def pixels(self):
        w, h = self.size
        return b"".join(bytes([i, 100 + i, 200 + i, 0]) for i in range(w * h))  # B, G, R, x

    def send(self, data):
        def frame(first, part):
            n = len(part)
            head = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n)
            self.writer.write(bytes([first]) + head + part)

        if self.ping:
            frame(0x89, b"hi")
        if self.fragment and len(data) > 1:
            frame(0x02, data[:1])
            frame(0x89, b"mid")  # a control frame between fragments
            frame(0x80, data[1:])
        else:
            frame(0x82, data)

    async def recv(self, n):
        while len(self.buffer) < n:
            first, second = await self.reader.readexactly(2)
            size = second & 127
            if size == 126:
                (size,) = struct.unpack(">H", await self.reader.readexactly(2))
            assert second & 128, "client frames must be masked"
            mask = await self.reader.readexactly(4)
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(await self.reader.readexactly(size)))
            if first & 15 == 10:
                self.pongs.append(data)
            else:
                self.buffer += data
        data, self.buffer = self.buffer[:n], self.buffer[n:]
        return data

    async def __call__(self, reader, writer):
        self.reader, self.writer, self.buffer = reader, writer, b""
        self.writers.append(writer)
        try:
            await self.talk()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()
            self.closed.set()

    async def talk(self):
        head = await self.reader.read(1)
        self.raw += head
        if not head:
            return
        self.raw += await self.reader.readuntil(b"\r\n\r\n")
        key = self.raw.split(b"Sec-WebSocket-Key: ")[1].split(b"\r\n")[0]
        accept = base64.b64encode(
            hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        )
        self.writer.write(
            b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n"
        )
        if self.silent:
            await self.reader.read()
            return
        if self.close_frame:
            self.writer.write(b"\x88\x00")
            await self.reader.read()
            return
        self.send(b"RFB 003.008\n")
        assert await self.recv(12) == b"RFB 003.008\n"
        self.send(b"\x01\x02")
        assert await self.recv(1) == b"\x02"
        self.send(CHALLENGE)
        ok = await self.recv(16) == console.vnc_response(PASSWORD, CHALLENGE)
        self.send(struct.pack(">I", 0 if ok and not self.fail_auth else 1))
        await self.recv(1)
        w, h = self.screen_size or self.size
        self.send(struct.pack(">HH", w, h) + bytes(16) + struct.pack(">I", 4) + b"QEMU")
        while True:
            kind = (await self.recv(1))[0]
            if kind == 0:
                await self.recv(19)
            elif kind == 2:
                _, count = struct.unpack(">BH", await self.recv(3))
                await self.recv(4 * count)
            elif kind == 4:
                down, _, sym = struct.unpack(">BHI", await self.recv(7))
                self.keys.append((down, sym))
            elif kind == 3:
                await self.recv(9)
                self.send(b"\x02")  # a bell first
                if self.resize_to:
                    self.size, self.resize_to = self.resize_to, None
                    self.send(struct.pack(">BxHHHHHi", 0, 1, 0, 0, *self.size, -223))
                else:
                    rect = struct.pack(">HHHHi", 0, 0, *self.size, 0)
                    self.send(struct.pack(">BxH", 0, 1) + rect + self.pixels())


class FakeApi:
    """The API client: hands out a console ticket and the token header."""

    def __init__(self, port):
        self.port = port
        self.posts = []

    async def post(self, path, data=None):
        self.posts.append((path, data))
        return {"data": {"port": str(self.port), "ticket": TICKET, "password": PASSWORD}}

    def _headers(self, method):
        return {"Authorization": TOKEN}


@pytest.fixture
async def vnc(tmp_path, monkeypatch):
    for var in PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    cert_file, key_file, fingerprint = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    fake = FakeConsole()
    listener = await asyncio.start_server(fake, "127.0.0.1", 0, ssl=ctx)
    port = listener.sockets[0].getsockname()[1]
    for name, value in {
        "PROXMOX_HOST": "127.0.0.1",
        "PROXMOX_PORT": str(port),
        "PROXMOX_TLS_FINGERPRINT": fingerprint,
        "PROXMOX_TLS_NAME": "",
        "PROXMOX_CA_BUNDLE": "",
    }.items():
        monkeypatch.setattr(client_mod, name, value)
    monkeypatch.setattr(console, "SETTLE", 0)
    fake.api = FakeApi(port)
    monkeypatch.setattr(server, "proxmox", fake.api)
    monkeypatch.setattr(server, "PROTECTED", frozenset())
    yield fake
    listener.close()  # not wait_closed(): it can hang on Windows's proactor
    for writer in fake.writers:
        writer.close()


def decode_png(data):
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    chunks, at = {}, 8
    while at < len(data):
        (size,) = struct.unpack(">I", data[at : at + 4])
        kind, body = data[at + 4 : at + 8], data[at + 8 : at + 8 + size]
        assert (
            zlib.crc32(kind + body) == struct.unpack(">I", data[at + 8 + size : at + 12 + size])[0]
        )
        chunks[kind] = body
        at += 12 + size
    width, height = struct.unpack(">II", chunks[b"IHDR"][:8])
    raw = zlib.decompress(chunks[b"IDAT"])
    rows = [raw[y * (width * 3 + 1) + 1 : (y + 1) * (width * 3 + 1)] for y in range(height)]
    return width, height, b"".join(rows)


def expected(width, height):
    return b"".join(bytes([200 + i, 100 + i, i]) for i in range(width * height))


async def shot(vnc):
    return await console.run(vnc.api, "pve01", 108, [], True)


def test_des_known_answer():
    """The classic DES vector (key 133457799BBCDFF1), through VNC's bit-reversed key."""
    key = bytes.fromhex("133457799BBCDFF1")
    password = bytes(int(f"{b:08b}"[::-1], 2) for b in key).decode("latin-1")
    plain = bytes.fromhex("0123456789ABCDEF")
    assert console.vnc_response(password, plain * 2).hex().upper() == "85E813540F0AB405" * 2


async def test_screenshot_pixels(vnc):
    width, height, image = await shot(vnc)
    assert (width, height) == (4, 2) and decode_png(image) == (4, 2, expected(4, 2))
    assert vnc.api.posts == [
        ("/nodes/pve01/qemu/108/vncproxy", {"websocket": 1, "generate-password": 1})
    ]
    assert f"Authorization: {TOKEN}".encode() in vnc.raw
    assert b"vncticket=PVEVNC%3ASECRETTICKET" in vnc.raw
    await asyncio.wait_for(vnc.closed.wait(), 5)  # the connection was closed


async def test_resize_asks_again_at_the_new_size(vnc):
    vnc.resize_to = (6, 3)
    width, height, image = await shot(vnc)
    assert decode_png(image) == (6, 3, expected(6, 3))


async def test_fragments_and_pings(vnc):
    vnc.fragment = vnc.ping = True
    assert decode_png((await shot(vnc))[2])[2] == expected(4, 2)
    assert b"hi" in vnc.pongs and b"mid" in vnc.pongs


@pytest.mark.parametrize(
    "setup,message",
    [
        ({"close_frame": True}, "closed the connection"),
        ({"fail_auth": True}, "authentication failed"),
        ({"screen_size": (9000, 9000)}, "screen size 9000x9000"),
    ],
)
async def test_bad_server(vnc, setup, message):
    for name, value in setup.items():
        setattr(vnc, name, value)
    with pytest.raises(console.ConsoleError, match=message) as e:
        await shot(vnc)
    for secret in (TICKET, PASSWORD, TOKEN):
        assert secret not in str(e.value)


async def test_oversized_frame_is_refused(vnc, monkeypatch):
    monkeypatch.setattr(console, "MAX_FRAME", 8)
    with pytest.raises(console.ConsoleError, match="more data than the limit"):
        await shot(vnc)


async def test_session_byte_limit(vnc, monkeypatch):
    monkeypatch.setattr(console, "MAX_SESSION_BYTES", 40)
    with pytest.raises(console.ConsoleError, match="more data than the limit"):
        await shot(vnc)


async def test_timeout(vnc, monkeypatch):
    vnc.silent = True
    monkeypatch.setattr(console, "BASE_TIMEOUT", 1.0)
    with pytest.raises(console.ConsoleError, match="didn't answer"):
        await shot(vnc)
    await asyncio.wait_for(vnc.closed.wait(), 5)


async def test_wrong_fingerprint_sends_nothing(vnc, monkeypatch):
    monkeypatch.setattr(client_mod, "PROXMOX_TLS_FINGERPRINT", "00" * 32)
    with pytest.raises(console.ConsoleError, match="fingerprint mismatch; nothing was sent"):
        await shot(vnc)
    await asyncio.wait_for(vnc.closed.wait(), 5)
    assert vnc.raw == b""


async def test_untrusted_certificate_sends_nothing(vnc, monkeypatch):
    monkeypatch.setattr(client_mod, "PROXMOX_TLS_FINGERPRINT", "")
    monkeypatch.setattr(client_mod, "PROXMOX_INSECURE_TLS", False)  # system CAs
    with pytest.raises(console.ConsoleError, match="isn't trusted"):
        await shot(vnc)
    assert vnc.raw == b""


async def test_keys_and_text(vnc):
    steps = console.parse_steps(
        [{"text": "aB!"}, {"key": "enter"}, {"key": "c", "modifiers": ["ctrl"]}, {"wait": 0.01}]
    )
    assert await console.run(vnc.api, "pve01", 108, steps, False) is None
    await asyncio.wait_for(vnc.closed.wait(), 5)
    shift, ctrl = 0xFFE1, 0xFFE3
    pressed = [sym for down, sym in vnc.keys if down]
    assert pressed == [ord("a"), shift, ord("B"), shift, ord("!"), 0xFF0D, ctrl, ord("c")]
    assert sorted(pressed) == sorted(sym for down, sym in vnc.keys if not down)  # all released


@pytest.mark.parametrize(
    "steps",
    [
        None,
        [],
        "text",
        [{"wait": 1}] * 51,
        [{}],
        ["enter"],
        [{"text": "a", "key": "enter"}],
        [{"text": "a", "modifiers": ["ctrl"]}],
        [{"text": ""}],
        [{"text": "line\n"}],
        [{"text": "caf\u00e9"}],
        [{"text": 5}],
        [{"text": "x" * 600}, {"text": "x" * 401}],
        [{"key": "Return"}],
        [{"key": ["enter"]}],
        [{"key": "a", "modifiers": "ctrl"}],
        [{"key": "a", "modifiers": ["hyper"]}],
        [{"key": "a", "modifiers": ["ctrl", "ctrl"]}],
        [{"wait": 0}],
        [{"wait": 11}],
        [{"wait": True}],
        [{"wait": float("nan")}],
        [{"wait": 10}] * 7,
        [{"text": "a", "extra": 1}],
    ],
)
def test_invalid_steps(steps):
    with pytest.raises(ValueError):
        console.parse_steps(steps)


async def test_invalid_input_sends_nothing(vnc):
    result = await server.call_tool("send_vm_console_input", {**VM, "steps": [{"text": "a\n"}]})
    assert result.is_error and not vnc.api.posts


@pytest.mark.parametrize("node", ["pve01\r\nX: y", "a?b", ".."])
async def test_bad_node_sends_nothing(vnc, node):
    with pytest.raises(ValueError):
        await console.run(vnc.api, node, 108, [], True)
    assert not vnc.api.posts


async def test_tool_returns_an_image_and_a_note(vnc):
    result = await server.call_tool("get_vm_screenshot", VM)
    assert not result.is_error, result.content[0].text
    assert json.loads(result.content[0].text) == {"data": {"width": 4, "height": 2}}
    image = result.content[1]
    assert image.type == "image" and image.mime_type == "image/png"
    assert decode_png(base64.b64decode(image.data))[2] == expected(4, 2)
    assert "screen" in result.content[2].text and "data" in result.content[2].text


async def test_input_with_screenshot(vnc):
    result = await server.call_tool(
        "send_vm_console_input", {**VM, "steps": [{"key": "enter"}], "screenshot": True}
    )
    assert not result.is_error, result.content[0].text
    assert json.loads(result.content[0].text)["data"] == {"steps_sent": 1, "width": 4, "height": 2}
    assert result.content[1].type == "image" and vnc.keys == [(1, 0xFF0D), (0, 0xFF0D)]


async def test_failure_says_how_far_it_got(vnc):
    vnc.fail_auth = True
    result = await server.call_tool("send_vm_console_input", {**VM, "steps": [{"key": "tab"}]})
    assert result.is_error and "0 of 1 steps were sent" in result.content[0].text


# --- the server's checks ----------------------------------------------------------------------


@pytest.fixture
def log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_LOG", str(path))
    monkeypatch.setattr(audit, "AUDIT_READS", False)
    monkeypatch.setattr(audit, "AUDIT_KEEP_DAYS", None)
    return path


SECRET_STEPS = [
    {"text": "hunter2-secret"},
    {"key": "q"},
    {"key": "c", "modifiers": ["ctrl"]},
    {"key": "enter"},
]


async def test_audit_has_lengths_and_key_names_only(vnc, log):
    await server.call_tool("send_vm_console_input", {**VM, "steps": SECRET_STEPS})
    text = log.read_text()
    for secret in ("hunter2", TICKET, PASSWORD, "topsecrettoken"):
        assert secret not in text
    entry = json.loads(text.splitlines()[-1])
    assert entry["outcome"] == "ok"
    assert entry["args"]["steps"] == [
        {"text": "*** (14 characters)"},
        {"key": "***"},
        {"key": "c", "modifiers": ["ctrl"]},
        {"key": "enter"},
    ]


async def test_screenshot_is_audited(vnc, log):
    await server.call_tool("get_vm_screenshot", VM)
    assert json.loads(log.read_text().splitlines()[-1])["tool"] == "get_vm_screenshot"


@pytest.mark.parametrize(
    "args",
    [
        {"steps": [{"text": "hunter2", "oops": "hunter2"}]},
        {"steps": [{"key": "hunter2"}]},
        {"steps": [{"text": "a", "key": "hunter2"}]},
        {"steps": [{"hunter2": 1}]},
        {"steps": ["hunter2"]},
        {"steps": "hunter2"},
        {"text": "hunter2"},
    ],
)
async def test_refused_input_is_not_logged_in_clear(vnc, log, args):
    result = await server.call_tool("send_vm_console_input", {**VM, **args})
    assert result.is_error
    assert "hunter2" not in log.read_text() and "hunter2" not in result.content[0].text


def test_nested_dry_run_arguments_are_redacted():
    out = audit.redact(
        {"tool": "send_vm_console_input", "arguments": {"steps": [{"text": "hunter2"}]}}, "dry_run"
    )
    assert "hunter2" not in json.dumps(out)


async def test_dry_run_shows_the_plan_and_sends_nothing(monkeypatch, log):
    from test_dry_run import Node

    node = Node()
    monkeypatch.setattr(server, "proxmox", node)
    monkeypatch.setattr(server, "PROTECTED", frozenset())
    result = await server.call_tool(
        "dry_run",
        {"tool": "send_vm_console_input", "arguments": {**VM, "steps": SECRET_STEPS}},
    )
    body = json.loads(result.content[0].text)
    assert not result.is_error, body
    assert body["request"]["path"] == "/nodes/pve01/qemu/108/vncproxy"
    assert body["steps"][0] == {"text": "*** (14 characters)"} and len(body["steps"]) == 4
    assert not node.writes and len(result.content) == 1
    assert "hunter2" not in result.content[0].text + log.read_text()


@pytest.mark.parametrize("tool", ["get_vm_screenshot", "send_vm_console_input"])
async def test_read_only_refuses(monkeypatch, tool):
    tools, _ = registry.build(list(registry.TOOLSETS), read_only=True)
    assert tool not in {t.name for t in tools}
    monkeypatch.setattr(client_mod, "PROXMOX_READ_ONLY", True)
    api = client_mod.ProxmoxClient()
    with pytest.raises(PermissionError, match="Read-only mode"):
        await console.run(api, "pve01", 108, [], True)
    await api.close()


@pytest.mark.parametrize("switch", ["PROXMOX_NO_GUEST_EXEC", "PROXMOX_NO_SECRETS"])
async def test_switches(monkeypatch, switch):
    names = {"get_vm_screenshot", "send_vm_console_input"}
    assert names <= gates.hidden(registry.all_tool_names(), {switch})
    monkeypatch.setattr(gates, "ENABLED", {switch})
    api = client_mod.ProxmoxClient()
    with pytest.raises(PermissionError, match=switch):
        await console.run(api, "pve01", 108, [], True)
    await api.close()


def test_classes_and_roles():
    assert registry.is_destructive("send_vm_console_input")
    assert not registry.is_destructive("get_vm_screenshot")
    assert not registry.is_read_only("get_vm_screenshot")
    assert not auth.allows("operator", "send_vm_console_input")
    assert not auth.allows("read", "get_vm_screenshot")


async def test_protected_guest(vnc, monkeypatch):
    monkeypatch.setattr(server, "PROTECTED", frozenset({108}))
    result = await server.call_tool("send_vm_console_input", {**VM, "steps": [{"key": "enter"}]})
    assert result.is_error and "protected" in result.content[0].text and not vnc.api.posts
    # Looking is allowed, as opening a console is.
    assert not (await server.call_tool("get_vm_screenshot", VM)).is_error

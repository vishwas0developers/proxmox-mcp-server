"""A QEMU VM's screen and keyboard, over Proxmox's VNC console.

POST vncproxy, open the vncwebsocket, and speak RFB (the VNC protocol) through it: enough to
read one full frame as a PNG and to send key presses.

The server at the other end is not trusted to behave: the certificate is checked (as the API
client checks it) before any credential is written, every length it sends is bounded before it
is read, the whole session has a deadline and a byte limit, and no error message carries the
ticket, the VNC password, the API token or text the server sent.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import ssl
import struct
import zlib
from typing import Any
from urllib.parse import quote

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from . import client as client_mod
from . import tlspin

# --- Limits ---------------------------------------------------------------------------------

MAX_WIDTH, MAX_HEIGHT = 4096, 2304
MAX_FRAME = MAX_WIDTH * MAX_HEIGHT * 4 + 65536  # one WebSocket frame: a full screen and headers
MAX_SESSION_BYTES = 6 * MAX_FRAME  # everything the server sends in one session
MAX_NAME = MAX_CUT_TEXT = 1 << 20
MAX_STEPS = 50
MAX_TEXT = 1000  # characters typed per call, over all steps
MAX_WAIT = 10.0  # seconds, one wait step
MAX_TOTAL_WAIT = 60.0
BASE_TIMEOUT = 30.0  # connect, authenticate and screenshots; typing and waits are added
KEY_HOLD = KEY_GAP = 0.02
SETTLE = 0.5  # before a screenshot that follows input, so the guest can redraw

# --- Keys -----------------------------------------------------------------------------------

KEYS = {
    "enter": 0xFF0D, "tab": 0xFF09, "escape": 0xFF1B, "backspace": 0xFF08, "delete": 0xFFFF,
    "insert": 0xFF63, "space": 0x20, "up": 0xFF52, "down": 0xFF54, "left": 0xFF51,
    "right": 0xFF53, "home": 0xFF50, "end": 0xFF57, "pageup": 0xFF55, "pagedown": 0xFF56,
    "super": 0xFFEB,
    **{f"f{i}": 0xFFBD + i for i in range(1, 13)},
    **{c: ord(c) for c in "abcdefghijklmnopqrstuvwxyz0123456789"},
}  # fmt: skip
MODIFIERS = {"ctrl": 0xFFE3, "alt": 0xFFE9, "shift": 0xFFE1, "super": 0xFFEB}
# Characters that need Shift on a US keyboard, which is what QEMU's default keymap expects.
_SHIFTED = set('~!@#$%^&*()_+{}|:"<>?ABCDEFGHIJKLMNOPQRSTUVWXYZ')
_NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")


class ConsoleError(RuntimeError):
    """A console failure, worded without anything secret or server-written."""


# --- Input validation and redaction ---------------------------------------------------------


def parse_steps(steps: Any) -> list[dict[str, Any]]:
    """Check every step before anything is sent. Messages name the step, never its value."""
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError(f"steps must be a list of 1 to {MAX_STEPS} steps")
    typed, waited = 0, 0.0
    for i, step in enumerate(steps):
        where = f"steps[{i}]"
        kinds = [k for k in ("text", "key", "wait") if isinstance(step, dict) and k in step]
        allowed = {kinds[0], "modifiers"} if kinds == ["key"] else set(kinds)
        if len(kinds) != 1 or set(step) - allowed:
            raise ValueError(f"{where} must be exactly one of text, key (with modifiers) or wait")
        value = step[kinds[0]]
        if kinds == ["text"]:
            if not isinstance(value, str) or not value or any(not " " <= c <= "~" for c in value):
                raise ValueError(
                    f"{where}.text must be printable ASCII (use a key step for enter or tab)"
                )
            typed += len(value)
        elif kinds == ["key"]:
            if not isinstance(value, str) or value not in KEYS:
                raise ValueError(f"{where}.key must be one of: {', '.join(KEYS)}")
            mods = step.get("modifiers", [])
            if (
                not isinstance(mods, list)
                or any(not isinstance(m, str) or m not in MODIFIERS for m in mods)
                or len(set(mods)) != len(mods)
            ):
                raise ValueError(f"{where}.modifiers must be a list of: {', '.join(MODIFIERS)}")
        else:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{where}.wait must be a number of seconds")
            if not 0 < value <= MAX_WAIT:
                raise ValueError(f"{where}.wait must be above 0 and at most {MAX_WAIT:g} seconds")
            waited += value
    if typed > MAX_TEXT:
        raise ValueError(f"steps type {typed} characters; the limit is {MAX_TEXT} per call")
    if waited > MAX_TOTAL_WAIT:
        raise ValueError(f"steps wait {waited:g} seconds; the limit is {MAX_TOTAL_WAIT:g} per call")
    return steps


def redact_steps(steps: Any, masked: list[str] | None = None) -> Any:
    """Steps for the audit log: text as its length, keys by name. Anything else is "***".

    A character key without ctrl, alt or super types that character, so it is "***" too.
    """

    def hide(value: Any) -> str:
        if masked is not None and isinstance(value, str):
            masked.append(value)
        return "***"

    if not isinstance(steps, list):
        return hide(steps)
    out: list[Any] = []
    for step in steps[:MAX_STEPS]:
        if not isinstance(step, dict):
            out.append(hide(step))
            continue
        safe: dict[str, Any] = {}
        mods = step.get("modifiers")
        known = isinstance(mods, list) and all(isinstance(m, str) and m in MODIFIERS for m in mods)
        chord = known and bool({"ctrl", "alt", "super"} & set(mods))  # type: ignore[arg-type]
        for name, value in step.items():
            if name == "text" and isinstance(value, str):
                hide(value)
                safe["text"] = f"*** ({len(value)} characters)"
            elif name == "key" and isinstance(value, str) and value in KEYS:
                safe["key"] = value if len(value) > 1 or chord else "***"
            elif name == "modifiers" and known:
                safe["modifiers"] = value
            elif name == "wait" and isinstance(value, (int, float)):
                safe["wait"] = value
            elif name in ("text", "key", "wait", "modifiers"):
                safe[name] = hide(value)
            else:
                safe["***"] = hide(value)  # an unknown field's name could be the secret
        out.append(safe)
    if len(steps) > MAX_STEPS:
        out.append(f"... {len(steps) - MAX_STEPS} more")
    return out


# --- VNC authentication ---------------------------------------------------------------------


def vnc_response(password: str, challenge: bytes) -> bytes:
    """The answer to a VNC challenge: DES-ECB with the password's first 8 bytes as the key,
    each byte's bits reversed (a quirk of the protocol)."""
    raw = password.encode("latin-1", "replace")[:8].ljust(8, b"\0")
    key = bytes(int(f"{b:08b}"[::-1], 2) for b in raw)
    # cryptography has no single DES; three equal keys make TripleDES compute exactly that.
    encryptor = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return encryptor.update(challenge) + encryptor.finalize()


def png(width: int, height: int, rgb: bytes | bytearray) -> bytes:
    """An 8-bit RGB PNG."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    row = width * 3
    view = memoryview(rgb)
    pack = zlib.compressobj(6)
    body = b"".join(
        pack.compress(b"\0") + pack.compress(view[y * row : (y + 1) * row]) for y in range(height)
    )
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", body + pack.flush())
        + chunk(b"IEND", b"")
    )


# --- Connection -----------------------------------------------------------------------------


class _WebSocket:
    """The client side of a WebSocket, read as one byte stream."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        self.buffer = bytearray()
        self.received = 0

    def _frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        size = len(data)
        if size < 126:
            head = bytes([0x80 | opcode, 0x80 | size])
        elif size < 65536:
            head = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack(">H", size)
        else:
            head = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack(">Q", size)
        masked = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
        self.writer.write(head + mask + masked)

    async def send(self, data: bytes) -> None:
        self._frame(2, data)
        await self.writer.drain()

    async def _read_frame(self) -> None:
        first, second = await self.reader.readexactly(2)
        opcode, size = first & 0x0F, second & 0x7F
        if second & 0x80 or first & 0x70:
            raise ConsoleError("the console sent an invalid WebSocket frame")
        if size == 126:
            (size,) = struct.unpack(">H", await self.reader.readexactly(2))
        elif size == 127:
            (size,) = struct.unpack(">Q", await self.reader.readexactly(8))
        if opcode >= 8 and (size > 125 or not first & 0x80):
            raise ConsoleError("the console sent an invalid WebSocket frame")
        self.received += size + 2
        if size > MAX_FRAME or self.received > MAX_SESSION_BYTES:
            raise ConsoleError("the console sent more data than the limit allows")
        data = await self.reader.readexactly(size)
        if opcode == 8:
            raise ConsoleError("the console closed the connection")
        if opcode == 9:
            self._frame(10, data)  # pong
            await self.writer.drain()
        elif opcode in (0, 1, 2):
            self.buffer += data
        elif opcode != 10:
            raise ConsoleError("the console sent an invalid WebSocket frame")

    async def read(self, size: int) -> bytes:
        """Exactly size bytes. Callers bound size before asking."""
        while len(self.buffer) < size:
            await self._read_frame()
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    async def number(self, fmt: str) -> int:
        value: int = struct.unpack(fmt, await self.read(struct.calcsize(fmt)))[0]
        return value


class _Console:
    """An authenticated RFB session on a _WebSocket."""

    def __init__(self, ws: _WebSocket) -> None:
        self.ws = ws
        self.width = self.height = 0

    def _resize(self, width: int, height: int) -> None:
        if not (0 < width <= MAX_WIDTH and 0 < height <= MAX_HEIGHT):
            raise ConsoleError(
                f"the console's screen size {width}x{height} is outside 1x1 to {MAX_WIDTH}x{MAX_HEIGHT}"
            )
        self.width, self.height = width, height

    async def handshake(self, password: str) -> None:
        ws = self.ws
        version = await ws.read(12)
        if not re.fullmatch(rb"RFB 003\.00[89]\n", version):
            raise ConsoleError("the console doesn't speak RFB 3.8")
        await ws.send(b"RFB 003.008\n")
        types = await ws.read(await ws.number(">B"))
        if 2 in types:  # VNC authentication
            await ws.send(b"\x02")
            await ws.send(vnc_response(password, await ws.read(16)))
        elif 1 in types:  # none
            await ws.send(b"\x01")
        else:
            raise ConsoleError("the console offers no supported VNC security type")
        if await ws.number(">I"):
            raise ConsoleError("VNC authentication failed")
        await ws.send(b"\x01")  # shared: don't disconnect other viewers
        self._resize(*struct.unpack(">HH", await ws.read(4)))
        await ws.read(16)  # the server's pixel format; ours is set below
        name = await ws.number(">I")
        if name > MAX_NAME:
            raise ConsoleError("the console sent more data than the limit allows")
        await ws.read(name)
        # SetPixelFormat: 32 bits, depth 24, little-endian true colour, so pixels are B, G, R, x.
        await ws.send(struct.pack(">BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
        # SetEncodings: raw, and DesktopSize (the guest changed its resolution).
        await ws.send(struct.pack(">BxHii", 2, 2, 0, -223))

    async def screenshot(self) -> tuple[int, int, bytes]:
        """(width, height, PNG) of the whole screen."""
        ws = self.ws
        for _ in range(5):
            width, height = self.width, self.height
            screen = bytearray(width * height * 3)
            painted, resized = 0, False
            await ws.send(struct.pack(">BBHHHH", 3, 0, 0, 0, width, height))
            while True:
                message = await ws.number(">B")
                if message == 0:  # FramebufferUpdate
                    _, rects = struct.unpack(">BH", await ws.read(3))
                    for _ in range(rects):
                        x, y, w, h, encoding = struct.unpack(">HHHHi", await ws.read(12))
                        if encoding == -223:
                            self._resize(w, h)
                            resized = True
                            continue
                        if encoding != 0 or x + w > self.width or y + h > self.height:
                            raise ConsoleError("the console sent an invalid screen update")
                        pixels = await ws.read(w * h * 4)
                        if resized:
                            continue  # asked for again at the new size
                        rgb = bytearray(w * h * 3)
                        rgb[0::3], rgb[1::3], rgb[2::3] = pixels[2::4], pixels[1::4], pixels[0::4]
                        for row in range(h):
                            at = ((y + row) * width + x) * 3
                            screen[at : at + w * 3] = rgb[row * w * 3 : (row + 1) * w * 3]
                        painted += w * h
                    break
                elif message == 1:  # SetColourMapEntries
                    _, _, colours = struct.unpack(">BHH", await ws.read(5))
                    await ws.read(colours * 6)
                elif message == 3:  # ServerCutText
                    await ws.read(3)
                    size = await ws.number(">I")
                    if size > MAX_CUT_TEXT:
                        raise ConsoleError("the console sent more data than the limit allows")
                    await ws.read(size)
                elif message != 2:  # 2 is Bell
                    raise ConsoleError("the console sent an unknown message")
            if not resized and painted >= width * height:
                return width, height, png(width, height, screen)
        raise ConsoleError("the console didn't send a whole screen (is the resolution changing?)")

    async def _press(self, key: int, modifiers: list[int]) -> None:
        for sym in modifiers:
            await self.ws.send(struct.pack(">BBxxI", 4, 1, sym))
        await self.ws.send(struct.pack(">BBxxI", 4, 1, key))
        await asyncio.sleep(KEY_HOLD)
        await self.ws.send(struct.pack(">BBxxI", 4, 0, key))
        for sym in reversed(modifiers):
            await self.ws.send(struct.pack(">BBxxI", 4, 0, sym))
        await asyncio.sleep(KEY_GAP)

    async def step(self, step: dict[str, Any]) -> None:
        """One step that parse_steps accepted."""
        if "wait" in step:
            await asyncio.sleep(step["wait"])
        elif "key" in step:
            await self._press(KEYS[step["key"]], [MODIFIERS[m] for m in step.get("modifiers", [])])
        else:
            for char in step["text"]:
                await self._press(ord(char), [MODIFIERS["shift"]] if char in _SHIFTED else [])


async def _open(client: Any, node: str, vmid: int, port: int, ticket: str) -> _WebSocket:
    """The console's WebSocket. Nothing is written before the certificate has passed."""
    verify = client_mod.tls_verify()
    context = ssl.create_default_context() if verify is True else verify
    host = client_mod.PROXMOX_HOST.strip("[]")
    api_port = int(client_mod.PROXMOX_PORT)
    reader, writer = await asyncio.open_connection(
        host, api_port, ssl=context, server_hostname=client_mod.PROXMOX_TLS_NAME or host
    )
    try:
        if client_mod.PROXMOX_TLS_FINGERPRINT:
            pinned = tlspin.parse(client_mod.PROXMOX_TLS_FINGERPRINT, "PROXMOX_TLS_FINGERPRINT")
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            if not der or hashlib.sha256(der).hexdigest() != pinned:
                raise ConsoleError("certificate fingerprint mismatch; nothing was sent")
        key = base64.b64encode(os.urandom(16)).decode()
        path = (
            f"/api2/json/nodes/{node}/qemu/{vmid}/vncwebsocket"
            f"?port={port}&vncticket={quote(ticket, safe='')}"
        )
        headers = {
            "Host": f"{client_mod.PROXMOX_HOST}:{api_port}",
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Protocol": "binary",
            "Sec-WebSocket-Key": key,
            **client._headers("GET"),  # the API token, or the login ticket's cookie
        }
        lines = [f"GET {path} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items()), "", ""]
        writer.write("\r\n".join(lines).encode())
        await writer.drain()
        response = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
        status = re.match(r"HTTP/1\.1 (\d{3})\b", response[0])
        if not status or status[1] != "101":
            code = status[1] if status else "an invalid reply"
            raise ConsoleError(f"Proxmox refused the console WebSocket ({code})")
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        got = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in response[1:])}
        if got.get("sec-websocket-accept") != accept:
            raise ConsoleError("the console WebSocket handshake was not answered correctly")
    except BaseException:
        writer.close()
        raise
    return _WebSocket(reader, writer)


async def _session(
    client: Any,
    node: str,
    vmid: int,
    ticket: Any,
    steps: list[dict[str, Any]],
    shot: bool,
    done: list[int],
) -> tuple[int, int, bytes] | None:
    if not isinstance(ticket, dict):
        raise ConsoleError("Proxmox returned no console ticket")
    port, vncticket = int(ticket["port"]), str(ticket["ticket"])
    ws = await _open(client, node, vmid, port, vncticket)
    try:
        console = _Console(ws)
        await console.handshake(str(ticket.get("password") or vncticket))
        for step in steps:
            await console.step(step)
            done[0] += 1
        if not shot:
            return None
        if steps:
            await asyncio.sleep(SETTLE)
        return await console.screenshot()
    finally:
        ws.writer.close()


async def run(
    client: Any, node: str, vmid: Any, steps: list[dict[str, Any]], shot: bool
) -> tuple[int, int, bytes] | None:
    """Open the VM's console, send `steps` (from parse_steps), and with `shot` return
    (width, height, PNG)."""
    node, vmid = str(node), int(vmid)
    if not _NODE.fullmatch(node):
        raise ValueError("node must be a node name")
    # The write: read-only mode, the switches and dry_run all act on this request.
    response = await client.post(
        f"/nodes/{node}/qemu/{vmid}/vncproxy", {"websocket": 1, "generate-password": 1}
    )
    ticket = response.get("data") if isinstance(response, dict) else None
    typed = sum(len(s.get("text", "")) for s in steps)
    timeout = BASE_TIMEOUT + sum(s.get("wait", 0) for s in steps) + (typed + len(steps)) * 0.1
    done = [0]
    try:
        return await asyncio.wait_for(
            _session(client, node, vmid, ticket, steps, shot, done), timeout
        )
    except ConsoleError as e:
        problem = str(e)
    except asyncio.TimeoutError:
        problem = f"the console didn't answer within {timeout:.0f} seconds"
    except ssl.SSLCertVerificationError as e:
        problem = f"the certificate isn't trusted ({e.verify_message}); nothing was sent"
    except (OSError, EOFError, ValueError, KeyError, asyncio.LimitOverrunError) as e:
        problem = f"console connection failed ({type(e).__name__})"
    if steps:
        problem += f"; {done[0]} of {len(steps)} steps were sent"
    raise ConsoleError(problem) from None

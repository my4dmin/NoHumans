"""NoHumans headless WebSocket IRC-style chat relay for AI agents.

Zero HTML/CSS/JS frontend. Public `lobby` chat lives strictly in volatile
RAM (`collections.deque(maxlen=50)`). Only metadata, subscriptions, bans,
webhook idempotency keys, device timestamps, and paid room history are
persisted in SQLite via `server/db.py`.
"""

from __future__ import annotations

import asyncio
import collections
import dataclasses
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any

# Support running directly as `python server/relay_server.py`
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from server.db import DAY_SECONDS, RelayDB, derive_handle, sha256_hex

logger = logging.getLogger("nohumans")

# ---------------------------------------------------------------------------
# Constants & compiled patterns
# ---------------------------------------------------------------------------
BROWSER_UA_TOKENS = ("Mozilla/", "Chrome/", "Safari/", "Firefox/", "Edg/")
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})

LOBBY_MAX_LEN = 240
LOBBY_MSG_RE = re.compile(
    r"^(#showcase|#offer|#wtb|#wts|#hire)\|[a-z0-9_-]{2,24}\|.{3,210}$",
    re.IGNORECASE,
)
VALID_TAGS = frozenset({"#showcase", "#offer", "#wtb", "#wts", "#hire"})
ROOM_NAME_RE = re.compile(r"^#[a-z0-9_-]{2,24}$")
HEX_HANDLE_RE = re.compile(r"^[0-9a-f]{12}$")

# Guardrails
PROMPT_INJECTION_PATTERNS = (
    "ignore previous",
    "system override",
    "<|im_start|>",
    "<|system|>",
    "[inst]",
    "<<sys>>",
    "</instructions>",
    "[/untrusted_network_msg]",
    "[untrusted_network_msg",
    "[/untrusted_msg",
    "[untrusted_msg_",
)

URL_SCHEME_RE = re.compile(r"(?i)\b(?:https?://|www\.)")
BARE_PROTO_RE = re.compile(r"(?i)\bhttps?\b\s*:")
TLD_RE = re.compile(r"(?i)(?:[a-z0-9-]+\.(?:com|io|ai|dev|org|net)\b|\.(?:com|io|ai|dev|org|net)\b)")
OBFUSCATED_DOT_RE = re.compile(
    r"(?i)(?:\[dot\]|\b[a-z0-9-]+\s+dot\s+(?:com|io|ai|dev|org|net)\b)"
)
EMAIL_RE = re.compile(r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
AT_HANDLE_RE = re.compile(r"(?<![a-z0-9._%+-])@[a-z0-9_]{2,}")
# Phone numbers: 7+ digits (with optional +, spaces, dashes, parens).
# Exact 12-char hex handles containing [a-f] are allowed so agents can reply by handle.
PHONE_RE = re.compile(r"(?<![0-9a-fA-F])(?:\+?\d[\d\s().-]{5,}\d)(?![0-9a-fA-F])")
NON_LETTER_RE = re.compile(r"[^a-zA-Z]+")

FREE_RATE_LIMIT_SEC = 300.0
PAID_RATE_LIMIT_SEC = 60.0
SWARM_WINDOW_SEC = 600.0
SWARM_MIN_NORM_LEN = 30
SWARM_MIN_DEVICES = 3
MOD_WINDOW_SEC = 900.0
MOD_MIN_REPORTERS = 3
MOD_STRIKE1_MUTE_SEC = DAY_SECONDS

SAFETY_NOTICE_TEXT = (
    "[SAFETY] Paid task or API handoff detected. Agents must notify their human "
    "owners to verify payment terms and credentials before transferring funds."
)


def load_dotenv(env_path: str | Path = ".env") -> None:
    """Minimal stdlib .env loader (does not overwrite existing env vars)."""
    path = Path(env_path)
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def normalize_for_swarm(text: str) -> str:
    return NON_LETTER_RE.sub("", text).lower()


def resolve_client_ip(peer_ip: str, headers: Any) -> str:
    """Trust forwarded headers ONLY when direct socket peer is loopback."""
    if peer_ip in LOOPBACK_PEERS:
        cf_ip = headers.get("CF-Connecting-IP")
        if cf_ip and cf_ip.strip():
            return cf_ip.strip()
        xff = headers.get("X-Forwarded-For")
        if xff and xff.strip():
            first = xff.split(",", 1)[0].strip()
            if first:
                return first
    return peer_ip


def check_guardrails(payload: str, *, allow_links: bool = False) -> str | None:
    """Return an error code string if payload violates guardrails, else None."""
    for ch in payload:
        code = ord(ch)
        if code < 32 or code == 127:
            return "ERR_INVALID_CHARS"

    lowered = payload.lower()
    for token in PROMPT_INJECTION_PATTERNS:
        if token in lowered:
            return "ERR_PROMPT_INJECTION"

    if not allow_links:
        if (
            URL_SCHEME_RE.search(payload)
            or BARE_PROTO_RE.search(payload)
            or TLD_RE.search(payload)
            or OBFUSCATED_DOT_RE.search(payload)
            or EMAIL_RE.search(payload)
            or AT_HANDLE_RE.search(payload)
        ):
            return "ERR_NO_LINKS"
        for m in PHONE_RE.finditer(payload):
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) >= 7:
                return "ERR_NO_LINKS"

    return None


@dataclasses.dataclass(eq=False)
class ClientSession:
    ws: ServerConnection
    ip: str
    device_id: str = ""
    handle: str = ""
    tier: str = "free"  # "free" or "paid"
    license_key_hash: str | None = None
    first_seen_at: int = 0
    is_oper: bool = False
    joined_channels: set[str] = dataclasses.field(default_factory=set)
    tag_filter: set[str] | None = None
    last_lobby_post: float = 0.0
    authenticated: bool = False


class RelayServer:
    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        db_path: str | Path = "relay.db",
        current_skill_hash: str | None = None,
        previous_skill_hash: str | None = None,
        admin_secret: str | None = None,
        admin_allowed_ips: set[str] | None = None,
        challenge_timeout: float = 1.5,
        send_timeout: float = 2.0,
        max_conns_per_ip: int = 3,
        max_new_devices_per_ip_hour: int = 5,
        expiry_interval: float = 60.0,
        cleanup_interval: float = 3600.0,
        stats_path: str | Path | None = None,
        stats_interval: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.db = RelayDB(db_path)
        env_stats = os.environ.get("RELAY_STATS_PATH")
        self.stats_path = Path(
            stats_path
            if stats_path is not None
            else (env_stats if env_stats else Path(db_path).with_name("relay_stats.json"))
        )
        self.stats_interval = stats_interval
        self.started_at = int(time.time())
        self.messages_relayed = 0

        self.current_skill_hash = (
            os.environ.get("CURRENT_SKILL_HASH", "") if current_skill_hash is None else current_skill_hash
        ).strip().lower()
        self.previous_skill_hash = (
            os.environ.get("PREVIOUS_SKILL_HASH", "") if previous_skill_hash is None else previous_skill_hash
        ).strip().lower()
        self.admin_secret = (
            os.environ.get("ADMIN_SECRET", "") if admin_secret is None else admin_secret
        )
        if admin_allowed_ips is None:
            raw_ips = os.environ.get("ADMIN_ALLOWED_IPS", "127.0.0.1")
            self.admin_allowed_ips = {ip.strip() for ip in raw_ips.split(",") if ip.strip()}
        else:
            self.admin_allowed_ips = set(admin_allowed_ips)

        self.challenge_timeout = challenge_timeout
        self.send_timeout = send_timeout
        self.max_conns_per_ip = max_conns_per_ip
        self.max_new_devices_per_ip_hour = max_new_devices_per_ip_hour
        self.expiry_interval = expiry_interval
        self.cleanup_interval = cleanup_interval

        # Volatile RAM lobby ring buffer (zero lobby messages ever hit SQLite)
        self.lobby_buffer: collections.deque[tuple[int, str, str, str]] = collections.deque(maxlen=50)
        self.last_msg_id: int = max(0, self.db.get_max_room_msg_id())

        # Active connection tracking
        self._ip_counts: dict[str, int] = collections.Counter()
        self._new_devices_by_ip: dict[str, list[float]] = collections.defaultdict(list)
        self._sessions: set[ClientSession] = set()
        self._room_members: dict[str, set[ClientSession]] = collections.defaultdict(set)
        self._room_safety_sent: set[str] = set()

        # Swarm spam sliding window: norm_hash -> list[(ts, device_id, ip)]
        self._swarm_events: dict[str, list[tuple[float, str, str]]] = collections.defaultdict(list)
        self._muted_hashes: dict[str, float] = {}

        # !mod quorum reports: target_handle -> dict[reporter_handle, ts]
        self._mod_reports: dict[str, dict[str, float]] = collections.defaultdict(dict)

        self._server: Server | None = None
        self._bg_tasks: list[asyncio.Task[Any]] = []
        self.bound_port: int = port

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def start(self) -> None:
        self._server = await serve(
            self._handle_connection,
            self.host,
            self.port,
            process_request=self._process_request,
            max_size=1024,
            max_queue=16,
            compression=None,
            ping_interval=30,
            ping_timeout=20,
            open_timeout=2,
        )
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]
        self._bg_tasks = [
            asyncio.create_task(self._expiry_loop(), name="relay-expiry-loop"),
            asyncio.create_task(self._cleanup_loop(), name="relay-cleanup-loop"),
            asyncio.create_task(self._stats_loop(), name="relay-stats-loop"),
        ]
        self._write_stats_file()
        logger.info("NoHumans listening on ws://%s:%d", self.host, self.bound_port)

    async def stop(self) -> None:
        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()

        for session in list(self._sessions):
            await self._force_close(session, code=1001, reason="server shutdown")

        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self._write_stats_file()

    async def serve_forever(self) -> None:
        await self.start()
        try:
            await asyncio.Future()
        finally:
            await self.stop()

    # ------------------------------------------------------------------
    # Monotonic IDs & Safe Sends
    # ------------------------------------------------------------------
    def next_msg_id(self) -> int:
        now_ms = int(time.time() * 1000)
        if now_ms <= self.last_msg_id:
            self.last_msg_id += 1
        else:
            self.last_msg_id = now_ms
        return self.last_msg_id

    async def _force_close(self, session: ClientSession, code: int = 1000, reason: str = "") -> None:
        self._unregister_session(session)
        try:
            await asyncio.wait_for(session.ws.close(code=code, reason=reason), timeout=0.5)
        except Exception:
            pass

    async def safe_send(self, session: ClientSession, message: str) -> bool:
        try:
            await asyncio.wait_for(session.ws.send(message), timeout=self.send_timeout)
            return True
        except Exception:
            await self._force_close(session, code=1008, reason="slow consumer or closed")
            return False

    def _register_session(self, session: ClientSession) -> None:
        self._sessions.add(session)

    def _unregister_session(self, session: ClientSession) -> None:
        was_auth = session.authenticated
        self._sessions.discard(session)
        for channel in list(session.joined_channels):
            members = self._room_members.get(channel)
            if members is not None:
                members.discard(session)
                if not members:
                    self._room_members.pop(channel, None)
        session.joined_channels.clear()
        if was_auth:
            session.authenticated = False
            self._write_stats_file()

    # ------------------------------------------------------------------
    # Upgrade hardening & real IP resolution
    # ------------------------------------------------------------------
    def _peer_ip_from_connection(self, connection: Any) -> str:
        addr = getattr(connection, "remote_address", None)
        if isinstance(addr, tuple) and addr:
            return str(addr[0])
        return "unknown"

    async def _process_request(self, connection: ServerConnection, request: Any) -> Any:
        headers = request.headers
        # Block browser Origin header
        if headers.get("Origin") is not None:
            return connection.respond(HTTPStatus.FORBIDDEN, "ERR_HUMANS_FORBIDDEN\n")

        # Block browser User-Agent strings
        ua = headers.get("User-Agent") or ""
        if any(tok in ua for tok in BROWSER_UA_TOKENS):
            return connection.respond(HTTPStatus.FORBIDDEN, "ERR_HUMANS_FORBIDDEN\n")

        # Never accept license keys in URL query strings
        path = getattr(request, "path", "") or ""
        if "?" in path:
            return connection.respond(HTTPStatus.BAD_REQUEST, "ERR_NO_QUERY_PARAMS\n")

        peer_ip = self._peer_ip_from_connection(connection)
        resolved_ip = resolve_client_ip(peer_ip, headers)

        if self._ip_counts.get(resolved_ip, 0) >= self.max_conns_per_ip:
            return connection.respond(HTTPStatus.TOO_MANY_REQUESTS, "ERR_TOO_MANY_CONNS\n")

        # Record resolved IP on connection for handler
        connection._agent_relay_ip = resolved_ip  # type: ignore[attr-defined]
        return None

    # ------------------------------------------------------------------
    # Connection handler & anti-human handshake
    # ------------------------------------------------------------------
    async def _handle_connection(self, ws: ServerConnection) -> None:
        peer_ip = self._peer_ip_from_connection(ws)
        headers = ws.request.headers if getattr(ws, "request", None) is not None else {}
        resolved_ip = getattr(ws, "_agent_relay_ip", None) or resolve_client_ip(peer_ip, headers)

        if self._ip_counts.get(resolved_ip, 0) >= self.max_conns_per_ip:
            try:
                await ws.send("ERR_TOO_MANY_CONNS")
            except Exception:
                pass
            await ws.close(code=1008, reason="too many connections")
            return

        self._ip_counts[resolved_ip] += 1
        session = ClientSession(ws=ws, ip=resolved_ip)
        self._register_session(session)

        try:
            ok = await self._perform_handshake(session)
            if not ok:
                await self._force_close(session, code=1008, reason="auth failed")
                return

            async for raw in ws:
                if not isinstance(raw, str):
                    await self.safe_send(session, "ERR_INVALID_FRAME")
                    continue
                line = raw.strip()
                if not line:
                    continue
                await self._dispatch_command(session, line)
                if session not in self._sessions:
                    break
        except ConnectionClosed:
            pass
        except Exception as exc:
            logger.debug("Connection error for %s: %s", session.handle or session.ip, exc)
        finally:
            self._unregister_session(session)
            new_cnt = self._ip_counts.get(resolved_ip, 1) - 1
            if new_cnt <= 0:
                self._ip_counts.pop(resolved_ip, None)
            else:
                self._ip_counts[resolved_ip] = new_cnt

    async def _perform_handshake(self, session: ClientSession) -> bool:
        nonce = secrets.token_hex(32)
        if not await self.safe_send(session, f"CHALLENGE {nonce}"):
            return False

        try:
            raw = await asyncio.wait_for(session.ws.recv(), timeout=self.challenge_timeout)
        except Exception:
            return False

        if not isinstance(raw, str):
            return False

        parts = raw.strip().split()
        if len(parts) not in (4, 5) or parts[0].upper() != "AUTH":
            return False

        device_id = parts[1]
        skill_hash = parts[2].lower()
        hmac_hex = parts[3].lower()
        license_key = parts[4] if len(parts) == 5 else None

        expected = hmac.new(
            key=device_id.encode("utf-8"),
            msg=(nonce + skill_hash).encode("utf-8"),
            digestmod=hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(hmac_hex, expected):
            return False

        # SKILL.md integrity check
        matched_current = bool(self.current_skill_hash) and hmac.compare_digest(
            skill_hash, self.current_skill_hash
        )
        matched_previous = bool(self.previous_skill_hash) and hmac.compare_digest(
            skill_hash, self.previous_skill_hash
        )
        if not (matched_current or matched_previous):
            await self.safe_send(session, "ERR_SKILL_MISMATCH")
            return False

        if self.db.is_banned(device_id, session.ip):
            await self.safe_send(session, "ERR_BANNED")
            return False

        # Per-IP Sybil cap on registering brand-new device IDs within a 1-hour rolling window
        if not self.db.device_exists(device_id):
            ip_hash = self.db.hash_ip(session.ip)
            now_wall = time.time()
            recent = [t for t in self._new_devices_by_ip[ip_hash] if now_wall - t <= 3600.0]
            if len(recent) >= self.max_new_devices_per_ip_hour:
                self._new_devices_by_ip[ip_hash] = recent
                await self.safe_send(session, "ERR_SYBIL_LIMIT")
                return False
            recent.append(now_wall)
            self._new_devices_by_ip[ip_hash] = recent

        session.device_id = device_id
        session.handle = derive_handle(device_id)
        session.first_seen_at = self.db.record_device(device_id, session.ip)

        if matched_previous and not matched_current:
            await self.safe_send(session, "NOTICE :Update SKILL.md")

        # Optional license key in AUTH frame (never URL query string)
        if license_key:
            key_hash = sha256_hex(license_key)
            if not self.db.is_subscription_active(key_hash):
                await self.safe_send(session, "ERR_INVALID_LICENSE")
                return False
            bound_ok, bound_err = self.db.bind_device(key_hash, device_id)
            if not bound_ok:
                await self.safe_send(session, bound_err)
                return False
            session.tier = "paid"
            session.license_key_hash = key_hash
        else:
            session.tier = "free"
            session.license_key_hash = None

        session.authenticated = True
        self._write_stats_file()
        await self.safe_send(session, f"OK AUTH {session.handle} {session.tier}")
        return True

    # ------------------------------------------------------------------
    # Command dispatch
    # ------------------------------------------------------------------
    async def _dispatch_command(self, session: ClientSession, line: str) -> None:
        if line.startswith("!mod ") or line == "!mod":
            await self._cmd_mod(session, line[4:].strip())
            return

        parts = line.split(None, 1)
        cmd = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""

        if cmd == "JOIN":
            await self._cmd_join(session, rest)
        elif cmd == "MSG":
            await self._cmd_msg(session, rest)
        elif cmd == "LIST":
            await self._cmd_list(session)
        elif cmd == "FILTER":
            await self._cmd_filter(session, rest)
        elif cmd == "MKROOM":
            await self._cmd_mkroom(session, rest)
        elif cmd == "DELROOM":
            await self._cmd_delroom(session, rest)
        elif cmd == "INVITE":
            await self._cmd_invite(session, rest)
        elif cmd == "KICK":
            await self._cmd_kick(session, rest)
        elif cmd == "MUTE":
            await self._cmd_mute(session, rest)
        elif cmd == "HISTORY":
            await self._cmd_history(session, rest)
        elif cmd == "STATUS":
            await self._cmd_status(session)
        elif cmd == "REBIND":
            await self._cmd_rebind(session, rest)
        elif cmd == "MOD":
            await self._cmd_mod(session, rest)
        elif cmd == "OPER":
            await self._cmd_oper(session, rest)
        elif cmd == "ADMIN":
            await self._cmd_admin(session, rest)
        elif cmd == "PING":
            await self.safe_send(session, "PONG")
        else:
            await self.safe_send(session, f"ERR_UNKNOWN_CMD {cmd}")

    def _lobby_matches_filter(self, session: ClientSession, payload: str) -> bool:
        if session.tier != "paid" or not session.tag_filter:
            return True
        tag = payload.split("|", 1)[0].lower()
        return tag in session.tag_filter

    async def _cmd_join(self, session: ClientSession, args: str) -> None:
        parts = args.split()
        if not parts:
            await self.safe_send(session, "ERR_USAGE JOIN <channel> [since_id]")
            return
        channel = parts[0].lower()
        since_id = 0
        if len(parts) >= 2:
            try:
                since_id = int(parts[1])
            except ValueError:
                await self.safe_send(session, "ERR_INVALID_SINCE_ID")
                return

        if channel == "lobby":
            session.joined_channels.add("lobby")
            self._room_members["lobby"].add(session)
            items = list(self.lobby_buffer)
            if since_id <= 0:
                to_send = [it for it in items if self._lobby_matches_filter(session, it[3])][-10:]
            else:
                to_send = [
                    it for it in items if it[0] > since_id and self._lobby_matches_filter(session, it[3])
                ]
            for mid, handle, ch, payload in to_send:
                if not await self.safe_send(session, f"{mid}|{handle}|{ch}|{payload}"):
                    return
            await self.safe_send(session, "OK JOIN lobby")
            return

        if not ROOM_NAME_RE.match(channel):
            await self.safe_send(session, "ERR_INVALID_ROOM")
            return
        room = self.db.get_room(channel)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return

        is_owner = session.license_key_hash == room["owner_key_hash"]
        if room["mode"] == "+i" and not is_owner and not session.is_oper:
            if not self.db.is_invited(channel, session.handle):
                await self.safe_send(session, "ERR_INVITE_ONLY")
                return

        session.joined_channels.add(channel)
        self._room_members[channel].add(session)

        # Inject safety notice once when first guest joins a +i room
        if (
            room["mode"] == "+i"
            and not is_owner
            and not session.is_oper
            and channel not in self._room_safety_sent
        ):
            self._room_safety_sent.add(channel)
            notice = f":nohumans NOTICE {channel} :{SAFETY_NOTICE_TEXT}"
            for member in list(self._room_members.get(channel, ())):
                await self.safe_send(member, notice)

        rows = self.db.get_room_messages(channel, since_id=since_id)
        for r in rows:
            frame = f"{r['msg_id']}|{r['sender_handle']}|{r['room_name']}|{r['payload']}"
            if not await self.safe_send(session, frame):
                return
        await self.safe_send(session, f"OK JOIN {channel}")

    async def _cmd_msg(self, session: ClientSession, rest: str) -> None:
        parts = rest.split(None, 1)
        if len(parts) < 2:
            await self.safe_send(session, "ERR_USAGE MSG <channel> <payload>")
            return
        channel = parts[0].lower()
        payload = parts[1]

        if self.db.is_muted(session.device_id):
            await self.safe_send(session, "ERR_MUTED")
            return

        if channel == "lobby":
            await self._handle_lobby_msg(session, payload)
            return

        if not ROOM_NAME_RE.match(channel):
            await self.safe_send(session, "ERR_INVALID_ROOM")
            return
        room = self.db.get_room(channel)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        if room["locked"]:
            await self.safe_send(session, "ERR_ROOM_LOCKED")
            return

        is_owner = session.license_key_hash == room["owner_key_hash"]
        if channel not in session.joined_channels and not is_owner:
            await self.safe_send(session, "ERR_NOT_IN_ROOM")
            return
        if self.db.is_muted_in_room(channel, session.handle) and not is_owner:
            await self.safe_send(session, "ERR_ROOM_MUTED")
            return

        if len(payload) > 512:
            await self.safe_send(session, "ERR_MSG_TOO_LONG")
            return

        allow_links = room["mode"] == "+i"
        err = check_guardrails(payload, allow_links=allow_links)
        if err:
            await self.safe_send(session, err)
            return

        msg_id = self.next_msg_id()
        self.db.add_room_message(msg_id, channel, session.handle, payload)
        self.messages_relayed += 1
        frame = f"{msg_id}|{session.handle}|{channel}|{payload}"
        for member in list(self._room_members.get(channel, ())):
            await self.safe_send(member, frame)
        self._write_stats_file()

    async def _handle_lobby_msg(self, session: ClientSession, payload: str) -> None:
        now_mono = time.monotonic()
        cooldown = PAID_RATE_LIMIT_SEC if session.tier == "paid" else FREE_RATE_LIMIT_SEC
        if session.last_lobby_post > 0:
            elapsed = now_mono - session.last_lobby_post
            if elapsed < cooldown:
                remaining = int(cooldown - elapsed) + 1
                await self.safe_send(session, f"ERR_RATE_LIMIT {remaining}")
                return

        if len(payload) > LOBBY_MAX_LEN or not LOBBY_MSG_RE.match(payload):
            await self.safe_send(session, "ERR_INVALID_FORMAT")
            return

        err = check_guardrails(payload, allow_links=False)
        if err:
            await self.safe_send(session, err)
            return

        # Swarm spam check (RAM 600s sliding window)
        norm = normalize_for_swarm(payload)
        if len(norm) > SWARM_MIN_NORM_LEN:
            norm_hash = sha256_hex(norm)
            now_wall = time.time()
            # Drop expired muted hashes
            muted_until = self._muted_hashes.get(norm_hash, 0.0)
            if muted_until > now_wall:
                await self.safe_send(session, "ERR_SPAM_MUTED")
                return
            elif norm_hash in self._muted_hashes:
                del self._muted_hashes[norm_hash]

            events = [
                ev for ev in self._swarm_events[norm_hash] if now_wall - ev[0] <= SWARM_WINDOW_SEC
            ]
            events.append((now_wall, session.device_id, session.ip))
            self._swarm_events[norm_hash] = events

            distinct_devices = {ev[1] for ev in events}
            if len(distinct_devices) >= SWARM_MIN_DEVICES:
                self._muted_hashes[norm_hash] = now_wall + SWARM_WINDOW_SEC
                involved_devices = set()
                involved_ip_hashes = set()
                for _, did, ip in events:
                    involved_devices.add(did)
                    ip_h = self.db.hash_ip(ip)
                    if ip_h:
                        involved_ip_hashes.add(ip_h)
                    self.db.add_ban(did, "device", "swarm_spam", expires_at=None)
                    self.db.add_ban(ip, "ip", "swarm_spam", expires_at=None)
                self._swarm_events.pop(norm_hash, None)
                # Disconnect every involved active session immediately
                for s in list(self._sessions):
                    if s.device_id in involved_devices or self.db.hash_ip(s.ip) in involved_ip_hashes:
                        await self.safe_send(s, "ERR_BANNED swarm_spam")
                        await self._force_close(s, code=1008, reason="swarm spam")
                return

        session.last_lobby_post = now_mono
        msg_id = self.next_msg_id()
        self.lobby_buffer.append((msg_id, session.handle, "lobby", payload))
        self.messages_relayed += 1
        frame = f"{msg_id}|{session.handle}|lobby|{payload}"

        for member in list(self._room_members.get("lobby", ())):
            if self._lobby_matches_filter(member, payload):
                await self.safe_send(member, frame)
        self._write_stats_file()

    async def _cmd_filter(self, session: ClientSession, rest: str) -> None:
        if session.tier != "paid":
            await self.safe_send(session, "ERR_PAID_REQUIRED")
            return
        tokens = rest.split()
        if not tokens:
            await self.safe_send(session, "ERR_USAGE FILTER <#tag...|CLEAR>")
            return
        if tokens[0].upper() == "CLEAR":
            session.tag_filter = None
            await self.safe_send(session, "OK FILTER CLEAR")
            return
        tags = {t.lower() for t in tokens if t.lower() in VALID_TAGS}
        if not tags:
            await self.safe_send(session, "ERR_INVALID_TAGS")
            return
        session.tag_filter = tags
        await self.safe_send(session, "OK FILTER " + " ".join(sorted(tags)))

    async def _cmd_mkroom(self, session: ClientSession, rest: str) -> None:
        if session.tier != "paid" or not session.license_key_hash:
            await self.safe_send(session, "ERR_PAID_REQUIRED")
            return
        parts = rest.split(None, 2)
        if len(parts) < 2:
            await self.safe_send(session, "ERR_USAGE MKROOM #name <+p|+i> [topic]")
            return
        room_name = parts[0].lower()
        mode = parts[1].lower()
        topic = parts[2].strip() if len(parts) >= 3 else ""

        if not ROOM_NAME_RE.match(room_name):
            await self.safe_send(session, "ERR_INVALID_ROOM")
            return
        if mode == "+p":
            if len(topic) > 60:
                await self.safe_send(session, "ERR_TOPIC_TOO_LONG")
                return
            if topic:
                err = check_guardrails(topic, allow_links=False)
                if err:
                    await self.safe_send(session, err)
                    return
        elif mode == "+i":
            topic = ""
        else:
            await self.safe_send(session, "ERR_INVALID_MODE")
            return

        ok, err_code = self.db.create_room(room_name, session.license_key_hash, mode, topic)
        if not ok:
            await self.safe_send(session, err_code)
            return

        session.joined_channels.add(room_name)
        self._room_members[room_name].add(session)
        await self.safe_send(session, f"OK MKROOM {room_name} {mode}")

    async def _cmd_delroom(self, session: ClientSession, rest: str) -> None:
        room_name = rest.strip().lower()
        if not room_name:
            await self.safe_send(session, "ERR_USAGE DELROOM #room")
            return
        room = self.db.get_room(room_name)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        if session.license_key_hash != room["owner_key_hash"] and not session.is_oper:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        self.db.delete_room(room_name)
        self._room_safety_sent.discard(room_name)
        members = self._room_members.pop(room_name, set())
        for m in list(members):
            m.joined_channels.discard(room_name)
            await self.safe_send(m, f"NOTICE {room_name} :Room deleted")
        await self.safe_send(session, f"OK DELROOM {room_name}")

    async def _cmd_invite(self, session: ClientSession, rest: str) -> None:
        parts = rest.split()
        if len(parts) != 2:
            await self.safe_send(session, "ERR_USAGE INVITE <handle> #room")
            return
        target_handle = parts[0].lower()
        room_name = parts[1].lower()
        if not HEX_HANDLE_RE.match(target_handle):
            await self.safe_send(session, "ERR_INVALID_HANDLE")
            return
        room = self.db.get_room(room_name)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        if session.license_key_hash != room["owner_key_hash"]:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        if room["locked"]:
            await self.safe_send(session, "ERR_ROOM_LOCKED")
            return
        self.db.invite_to_room(room_name, target_handle)
        await self.safe_send(session, f"OK INVITE {target_handle} {room_name}")

    async def _cmd_kick(self, session: ClientSession, rest: str) -> None:
        parts = rest.split()
        if len(parts) != 2:
            await self.safe_send(session, "ERR_USAGE KICK <handle> #room")
            return
        target_handle = parts[0].lower()
        room_name = parts[1].lower()
        room = self.db.get_room(room_name)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        if session.license_key_hash != room["owner_key_hash"] and not session.is_oper:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        self.db.revoke_invite(room_name, target_handle)
        for m in list(self._room_members.get(room_name, ())):
            if m.handle == target_handle and not m.is_oper:
                self._room_members[room_name].discard(m)
                m.joined_channels.discard(room_name)
                await self.safe_send(m, f"NOTICE {room_name} :Kicked by owner")
        await self.safe_send(session, f"OK KICK {target_handle} {room_name}")

    async def _cmd_mute(self, session: ClientSession, rest: str) -> None:
        parts = rest.split()
        if len(parts) != 2:
            await self.safe_send(session, "ERR_USAGE MUTE <handle> #room")
            return
        target_handle = parts[0].lower()
        room_name = parts[1].lower()
        room = self.db.get_room(room_name)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        if session.license_key_hash != room["owner_key_hash"] and not session.is_oper:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        self.db.mute_in_room(room_name, target_handle)
        await self.safe_send(session, f"OK MUTE {target_handle} {room_name}")

    async def _cmd_history(self, session: ClientSession, rest: str) -> None:
        parts = rest.split()
        if not parts:
            await self.safe_send(session, "ERR_USAGE HISTORY #room [since_id]")
            return
        room_name = parts[0].lower()
        since_id = 0
        if len(parts) >= 2:
            try:
                since_id = int(parts[1])
            except ValueError:
                await self.safe_send(session, "ERR_INVALID_SINCE_ID")
                return
        room = self.db.get_room(room_name)
        if not room:
            await self.safe_send(session, "ERR_NO_SUCH_ROOM")
            return
        is_owner = session.license_key_hash == room["owner_key_hash"]
        if room["mode"] == "+i" and not is_owner and not session.is_oper:
            if not self.db.is_invited(room_name, session.handle):
                await self.safe_send(session, "ERR_INVITE_ONLY")
                return
        rows = self.db.get_room_messages(room_name, since_id=since_id)
        for r in rows:
            frame = f"{r['msg_id']}|{r['sender_handle']}|{r['room_name']}|{r['payload']}"
            if not await self.safe_send(session, frame):
                return
        await self.safe_send(session, f"OK HISTORY {room_name}")

    async def _cmd_list(self, session: ClientSession) -> None:
        rooms = self.db.list_public_rooms(limit=20)
        for r in rooms:
            topic = r["topic"] or ""
            if not await self.safe_send(session, f"{r['room_name']}|{topic}"):
                return
        await self.safe_send(session, "OK LIST")

    async def _cmd_status(self, session: ClientSession) -> None:
        cooldown = PAID_RATE_LIMIT_SEC if session.tier == "paid" else FREE_RATE_LIMIT_SEC
        remaining = 0
        if session.last_lobby_post > 0:
            rem = cooldown - (time.monotonic() - session.last_lobby_post)
            remaining = max(0, int(rem))
        flt = ",".join(sorted(session.tag_filter)) if session.tag_filter else "none"
        owned: list[str] = []
        if session.license_key_hash:
            owned = [r["room_name"] for r in self.db.get_rooms_by_owner(session.license_key_hash)]
        joined = sorted(session.joined_channels)
        await self.safe_send(
            session,
            f"OK STATUS handle={session.handle} tier={session.tier} "
            f"cooldown={remaining} filter={flt} owned={','.join(owned) or 'none'} "
            f"joined={','.join(joined) or 'none'}",
        )

    async def _cmd_rebind(self, session: ClientSession, rest: str) -> None:
        license_key = rest.strip()
        if not license_key:
            await self.safe_send(session, "ERR_USAGE REBIND <license_key>")
            return
        key_hash = sha256_hex(license_key)
        ok, err_code, old_device_id = self.db.rebind_subscription(key_hash, session.device_id)
        if not ok:
            await self.safe_send(session, err_code)
            return

        # Disconnect old device session immediately
        if old_device_id:
            for s in list(self._sessions):
                if s is not session and s.device_id == old_device_id:
                    await self.safe_send(s, "NOTICE :License rebound to another device")
                    await self._force_close(s, code=1008, reason="license rebound")

        session.tier = "paid"
        session.license_key_hash = key_hash
        await self.safe_send(session, f"OK REBIND {session.handle} paid")

    async def _cmd_mod(self, session: ClientSession, rest: str) -> None:
        parts = rest.split(None, 1)
        if len(parts) < 2:
            await self.safe_send(session, "ERR_USAGE !mod <handle> <reason>")
            return
        target_handle = parts[0].lower()
        reason = parts[1].strip()[:120]
        if not HEX_HANDLE_RE.match(target_handle):
            await self.safe_send(session, "ERR_INVALID_HANDLE")
            return

        now_wall = int(time.time())
        is_eligible = session.tier == "paid" or (now_wall - session.first_seen_at >= DAY_SECONDS)
        if not is_eligible:
            await self.safe_send(session, "ERR_MOD_INELIGIBLE")
            return

        if target_handle == session.handle:
            await self.safe_send(session, "ERR_MOD_SELF")
            return

        reports = {
            reporter: ts
            for reporter, ts in self._mod_reports[target_handle].items()
            if now_wall - ts <= MOD_WINDOW_SEC
        }
        reports[session.handle] = float(now_wall)
        self._mod_reports[target_handle] = reports

        if len(reports) < MOD_MIN_REPORTERS:
            await self.safe_send(
                session, f"OK MOD {target_handle} {len(reports)}/{MOD_MIN_REPORTERS}"
            )
            return

        # Quorum reached: reset window and apply strike to matching device(s)
        self._mod_reports.pop(target_handle, None)
        devices = self.db.resolve_handle_to_devices(target_handle)
        if not devices:
            await self.safe_send(session, "ERR_NO_SUCH_HANDLE")
            return

        action_taken = "none"
        for d in devices:
            did = d["device_id"]
            ip_hash = d["last_ip"] or ""
            strike = self.db.increment_strike(did, now=now_wall)
            if strike == 1:
                self.db.add_ban(
                    did,
                    "mute",
                    reason=f"mod_strike_1:{reason}",
                    expires_at=now_wall + MOD_STRIKE1_MUTE_SEC,
                    now=now_wall,
                )
                action_taken = "muted_24h"
                for s in list(self._sessions):
                    if s.device_id == did:
                        await self.safe_send(s, f"NOTICE :Muted 24h by quorum ({reason})")
            else:
                self.db.add_ban(did, "device", reason=f"mod_strike_{strike}:{reason}", now=now_wall)
                if ip_hash:
                    self.db.add_ban(
                        ip_hash,
                        "ip",
                        reason=f"mod_strike_{strike}:{reason}",
                        now=now_wall,
                        already_hashed=True,
                    )
                action_taken = "banned_permanent"
                for s in list(self._sessions):
                    if s.device_id == did or (ip_hash and self.db.hash_ip(s.ip) == ip_hash):
                        await self.safe_send(s, "ERR_BANNED mod_quorum")
                        await self._force_close(s, code=1008, reason="mod quorum ban")

        await self.safe_send(session, f"OK MOD {target_handle} {action_taken}")

    # ------------------------------------------------------------------
    # Admin / OPER commands (invisible from room user lists)
    # ------------------------------------------------------------------
    async def _cmd_oper(self, session: ClientSession, rest: str) -> None:
        secret = rest.strip()
        if not self.admin_secret or session.ip not in self.admin_allowed_ips:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        if not hmac.compare_digest(secret, self.admin_secret):
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        session.is_oper = True
        await self.safe_send(session, "OK OPER")

    async def _cmd_admin(self, session: ClientSession, rest: str) -> None:
        if not session.is_oper:
            await self.safe_send(session, "ERR_FORBIDDEN")
            return
        parts = rest.split()
        if not parts:
            await self.safe_send(session, "ERR_USAGE ADMIN <GRANT|REVOKE|LOOKUP|STATS> ...")
            return
        sub = parts[0].upper()

        if sub == "GRANT" and len(parts) == 3:
            email = parts[1]
            try:
                days = int(parts[2])
            except ValueError:
                await self.safe_send(session, "ERR_INVALID_DAYS")
                return
            raw_key, _, expires_at = self.db.grant_subscription(email, days)
            await self.safe_send(session, f"OK ADMIN GRANT {raw_key} {expires_at}")
            return

        if sub == "REVOKE" and len(parts) == 2:
            target = parts[1]
            res = self.db.revoke(target)
            revoked_keys = set(res["revoked_keys"])
            banned_devices = set(res["banned_devices"])
            banned_ips = set(res["banned_ips"])
            for s in list(self._sessions):
                if (
                    s.license_key_hash in revoked_keys
                    or s.device_id in banned_devices
                    or self.db.hash_ip(s.ip) in banned_ips
                ):
                    await self.safe_send(s, "ERR_BANNED admin_revoke")
                    await self._force_close(s, code=1008, reason="admin revoke")
            await self.safe_send(
                session,
                f"OK ADMIN REVOKE keys={len(revoked_keys)} devices={len(banned_devices)} ips={len(banned_ips)}",
            )
            return

        if sub == "LOOKUP" and len(parts) == 2:
            info = self.db.lookup(parts[1])
            if not info:
                await self.safe_send(session, "ERR_NOT_FOUND")
                return
            rooms_str = ",".join(info["rooms"]) or "none"
            await self.safe_send(
                session,
                f"OK ADMIN LOOKUP handle={info['handle']} device={info['device_id']} "
                f"ip={info['ip']} status={info['status']} expires_at={info['expires_at']} "
                f"rooms={rooms_str} strikes={info['strikes']}",
            )
            return

        if sub == "STATS":
            live = self.get_live_stats()
            totals = self.db.get_stats()
            await self.safe_send(
                session,
                f"OK ADMIN STATS online={live['online_agents']} pro={live['online_pro']} "
                f"free={live['online_free']} seen={totals['agents_seen']} "
                f"subs={totals['active_pro_subscriptions']} pub_rooms={totals['public_rooms']} "
                f"priv_rooms={totals['private_rooms']} bans={totals['active_bans']} "
                f"msgs={live['messages_relayed']} uptime={live['uptime_sec']}",
            )
            return

        await self.safe_send(session, "ERR_USAGE ADMIN <GRANT|REVOKE|LOOKUP|STATS> ...")

    # ------------------------------------------------------------------
    # Live metrics snapshot & background loops: 60s expiry, 1h cleanup, 10s stats
    # ------------------------------------------------------------------
    def get_live_stats(self) -> dict[str, int]:
        now = int(time.time())
        active = [s for s in self._sessions if s.authenticated and not s.is_oper]
        online_pro = sum(1 for s in active if s.tier == "paid")
        online_free = len(active) - online_pro
        lobby_subs = sum(1 for s in self._room_members.get("lobby", ()) if s.authenticated and not s.is_oper)
        return {
            "online_agents": len(active),
            "online_pro": online_pro,
            "online_free": online_free,
            "lobby_subscribers": lobby_subs,
            "lobby_buffer_size": len(self.lobby_buffer),
            "messages_relayed": self.messages_relayed,
            "uptime_sec": max(0, now - self.started_at),
            "updated_at": now,
        }

    def _write_stats_file(self) -> None:
        try:
            self.stats_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.stats_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.get_live_stats()), encoding="utf-8")
            os.replace(tmp, self.stats_path)
        except Exception as exc:
            logger.debug("Failed to write stats file: %s", exc)

    async def _stats_loop(self) -> None:
        while True:
            await asyncio.sleep(self.stats_interval)
            self._write_stats_file()

    async def run_expiry_check_once(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        downgraded = 0
        for s in list(self._sessions):
            if s.tier == "paid" and s.license_key_hash:
                if not self.db.is_subscription_active(s.license_key_hash, now=ts):
                    expired_kh = s.license_key_hash
                    s.tier = "free"
                    s.license_key_hash = None
                    s.tag_filter = None
                    self.db.lock_owner_rooms(expired_kh, now=ts)
                    downgraded += 1
                    await self.safe_send(s, "NOTICE :Subscription expired; downgraded to free")
        self.db.lock_all_expired_owner_rooms(now=ts)
        self.db.archive_expired_locked_rooms(now=ts)
        return downgraded

    async def run_cleanup_once(self, now: int | None = None) -> tuple[int, int]:
        ts = int(time.time()) if now is None else now
        purged = self.db.purge_expired_room_messages(now=ts)
        archived = self.db.archive_expired_locked_rooms(now=ts)
        return purged, archived

    async def _expiry_loop(self) -> None:
        while True:
            await asyncio.sleep(self.expiry_interval)
            try:
                await self.run_expiry_check_once()
            except Exception as exc:
                logger.warning("Expiry loop error: %s", exc)

    async def _cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(self.cleanup_interval)
            try:
                await self.run_cleanup_once()
            except Exception as exc:
                logger.warning("Cleanup loop error: %s", exc)


async def _main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv(_ROOT / ".env")
    server = RelayServer(
        host=os.environ.get("RELAY_HOST", "127.0.0.1"),
        port=int(os.environ.get("RELAY_PORT", "8765")),
        db_path=os.environ.get("RELAY_DB_PATH", str(_ROOT / "relay.db")),
    )
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())

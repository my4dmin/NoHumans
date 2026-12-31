"""SQLite persistence layer for NoHumans.

Strictly stores metadata, subscriptions, bans, webhook idempotency keys,
device timestamps, and paid room (+p / +i) history. Public `lobby` chat
messages are NEVER written to SQLite.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterator

DAY_SECONDS = 86400
ROOM_MSG_TTL_SECONDS = 7 * DAY_SECONDS
LOCKED_ROOM_ARCHIVE_SECONDS = 7 * DAY_SECONDS
ROOM_MSG_CAP = 1000
REBIND_WINDOW_SECONDS = 30 * DAY_SECONDS
REBIND_MAX_PER_WINDOW = 2
MAX_PUBLIC_ROOMS_PER_OWNER = 3
MAX_PRIVATE_ROOMS_PER_OWNER = 1


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def derive_handle(device_id: str) -> str:
    return sha256_hex(device_id)[:12]


class RelayDB:
    def __init__(self, db_path: str | Path = "relay.db") -> None:
        self.db_path = str(db_path)
        self._ip_salt = ""
        self.init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS subscriptions (
                    key_hash TEXT PRIMARY KEY,
                    customer_email TEXT NOT NULL,
                    whop_membership_id TEXT UNIQUE,
                    status TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    bound_device_id TEXT,
                    rebind_count INTEGER DEFAULT 0,
                    last_rebind_at INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS rooms (
                    room_name TEXT PRIMARY KEY,
                    owner_key_hash TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    topic TEXT,
                    locked INTEGER DEFAULT 0,
                    locked_at INTEGER DEFAULT 0,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS room_messages (
                    msg_id INTEGER PRIMARY KEY,
                    room_name TEXT NOT NULL,
                    sender_handle TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_room_messages_room_id
                    ON room_messages(room_name, msg_id);
                CREATE INDEX IF NOT EXISTS idx_room_messages_expires
                    ON room_messages(expires_at);

                CREATE TABLE IF NOT EXISTS bans (
                    target TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    reason TEXT,
                    expires_at INTEGER,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhook_events (
                    webhook_id TEXT PRIMARY KEY,
                    processed_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    first_seen_at INTEGER NOT NULL
                );

                -- Auxiliary metadata / moderation tables (zero lobby chat stored)
                CREATE TABLE IF NOT EXISTS device_meta (
                    device_id TEXT PRIMARY KEY,
                    handle TEXT NOT NULL,
                    last_ip TEXT
                );

                CREATE TABLE IF NOT EXISTS subscription_prefixes (
                    key_hash TEXT PRIMARY KEY,
                    key_prefix TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rebind_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_hash TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    rebound_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_rebind_history_key_time
                    ON rebind_history(key_hash, rebound_at);

                CREATE TABLE IF NOT EXISTS room_invites (
                    room_name TEXT NOT NULL,
                    target_handle TEXT NOT NULL,
                    invited_at INTEGER NOT NULL,
                    PRIMARY KEY (room_name, target_handle)
                );

                CREATE TABLE IF NOT EXISTS room_mutes (
                    room_name TEXT NOT NULL,
                    target_handle TEXT NOT NULL,
                    muted_at INTEGER NOT NULL,
                    PRIMARY KEY (room_name, target_handle)
                );

                CREATE TABLE IF NOT EXISTS strikes (
                    device_id TEXT PRIMARY KEY,
                    count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS server_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            env_salt = os.environ.get("IP_HASH_SALT", "").strip()
            if env_salt:
                self._ip_salt = env_salt
            else:
                row = conn.execute(
                    "SELECT value FROM server_meta WHERE key = 'ip_hash_salt'"
                ).fetchone()
                if row and row["value"]:
                    self._ip_salt = str(row["value"])
                else:
                    self._ip_salt = secrets.token_hex(32)
                    conn.execute(
                        "INSERT OR REPLACE INTO server_meta(key, value) VALUES ('ip_hash_salt', ?)",
                        (self._ip_salt,),
                    )
            conn.commit()

    def hash_ip(self, ip: str) -> str:
        """Return server-salted HMAC-SHA256 hash of an IP address (never store raw IPs)."""
        clean = (ip or "").strip()
        if not clean or clean == "unknown":
            return ""
        return hmac.new(
            self._ip_salt.encode("utf-8"),
            clean.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:32]

    def ping(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)

    def get_pragmas(self) -> dict[str, Any]:
        with self._connect() as conn:
            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            return {"journal_mode": journal_mode, "busy_timeout": busy_timeout}

    # ------------------------------------------------------------------
    # Devices, bans, mutes, strikes
    # ------------------------------------------------------------------
    def device_exists(self, device_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return row is not None

    def record_device(self, device_id: str, ip: str, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        handle = derive_handle(device_id)
        ip_hash = self.hash_ip(ip)
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO devices(device_id, first_seen_at) VALUES (?, ?)",
                (device_id, ts),
            )
            conn.execute(
                """
                INSERT INTO device_meta(device_id, handle, last_ip)
                VALUES (?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET handle = excluded.handle, last_ip = excluded.last_ip
                """,
                (device_id, handle, ip_hash),
            )
            row = conn.execute(
                "SELECT first_seen_at FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            conn.commit()
            return int(row["first_seen_at"])

    def get_device_first_seen(self, device_id: str) -> int | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT first_seen_at FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return int(row["first_seen_at"]) if row else None

    def resolve_handle_to_devices(self, handle: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT device_id, handle, last_ip FROM device_meta WHERE handle = ?",
                (handle.lower(),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_device_meta(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT device_id, handle, last_ip FROM device_meta WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return dict(row) if row else None

    def add_ban(
        self,
        target: str,
        target_type: str,
        reason: str,
        expires_at: int | None = None,
        now: int | None = None,
        *,
        already_hashed: bool = False,
    ) -> None:
        ts = int(time.time()) if now is None else now
        stored_target = target
        if target_type == "ip" and not already_hashed:
            stored_target = self.hash_ip(target)
            if not stored_target:
                return
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO bans(target, target_type, reason, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(target) DO UPDATE SET
                    target_type = excluded.target_type,
                    reason = excluded.reason,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (stored_target, target_type, reason, expires_at, ts),
            )
            conn.commit()

    def is_banned(self, device_id: str, ip: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else now
        ip_hash = self.hash_ip(ip)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM bans
                WHERE ((target = ? AND target_type = 'device')
                    OR (target = ? AND target_type = 'ip'))
                  AND (expires_at IS NULL OR expires_at > ?)
                LIMIT 1
                """,
                (device_id, ip_hash, ts),
            ).fetchone()
            return row is not None

    def is_muted(self, device_id: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM bans
                WHERE target = ? AND target_type = 'mute'
                  AND (expires_at IS NULL OR expires_at > ?)
                LIMIT 1
                """,
                (device_id, ts),
            ).fetchone()
            return row is not None

    def increment_strike(self, device_id: str, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO strikes(device_id, count, updated_at)
                VALUES (?, 1, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    count = count + 1,
                    updated_at = excluded.updated_at
                """,
                (device_id, ts),
            )
            row = conn.execute(
                "SELECT count FROM strikes WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            conn.commit()
            return int(row["count"])

    def get_strike_count(self, device_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM strikes WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return int(row["count"]) if row else 0

    # ------------------------------------------------------------------
    # Subscriptions, Whop webhooks, rebind
    # ------------------------------------------------------------------
    def get_subscription_by_key_hash(self, key_hash: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
            return dict(row) if row else None

    def get_subscription_by_membership_id(self, membership_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE whop_membership_id = ?",
                (membership_id,),
            ).fetchone()
            return dict(row) if row else None

    def is_subscription_active(self, key_hash: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else now
        sub = self.get_subscription_by_key_hash(key_hash)
        if not sub:
            return False
        return sub["status"] == "active" and int(sub["expires_at"]) > ts

    def grant_subscription(
        self,
        email: str,
        days: int,
        now: int | None = None,
    ) -> tuple[str, str, int]:
        ts = int(time.time()) if now is None else now
        raw_key = f"nh_live_{secrets.token_hex(16)}"
        key_hash = sha256_hex(raw_key)
        expires_at = ts + max(1, int(days)) * DAY_SECONDS
        prefix = raw_key[:14]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO subscriptions(
                    key_hash, customer_email, whop_membership_id, status,
                    expires_at, bound_device_id, rebind_count, last_rebind_at
                )
                VALUES (?, ?, NULL, 'active', ?, NULL, 0, 0)
                """,
                (key_hash, email, expires_at),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO subscription_prefixes(key_hash, key_prefix)
                VALUES (?, ?)
                """,
                (key_hash, prefix),
            )
            conn.commit()
        return raw_key, key_hash, expires_at

    def bind_device(self, key_hash: str, device_id: str) -> tuple[bool, str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT bound_device_id FROM subscriptions WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
            if not row:
                return False, "ERR_INVALID_LICENSE"
            bound = row["bound_device_id"]
            if bound is None or bound == device_id:
                if bound is None:
                    conn.execute(
                        "UPDATE subscriptions SET bound_device_id = ? WHERE key_hash = ?",
                        (device_id, key_hash),
                    )
                    conn.commit()
                return True, "OK"
            return False, "ERR_LICENSE_BOUND"

    def rebind_subscription(
        self,
        key_hash: str,
        new_device_id: str,
        now: int | None = None,
    ) -> tuple[bool, str, str | None]:
        ts = int(time.time()) if now is None else now
        window_start = ts - REBIND_WINDOW_SECONDS
        with self._connect() as conn:
            sub = conn.execute(
                "SELECT * FROM subscriptions WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
            if not sub:
                return False, "ERR_INVALID_LICENSE", None
            if sub["status"] != "active" or int(sub["expires_at"]) <= ts:
                return False, "ERR_LICENSE_EXPIRED", None

            old_device_id = sub["bound_device_id"]
            if old_device_id == new_device_id:
                return True, "OK", None

            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM rebind_history
                WHERE key_hash = ? AND rebound_at >= ?
                """,
                (key_hash, window_start),
            ).fetchone()
            recent_rebinds = int(count_row["cnt"])
            if recent_rebinds >= REBIND_MAX_PER_WINDOW:
                return False, "ERR_REBIND_LIMIT", None

            conn.execute(
                "INSERT INTO rebind_history(key_hash, device_id, rebound_at) VALUES (?, ?, ?)",
                (key_hash, new_device_id, ts),
            )
            conn.execute(
                """
                UPDATE subscriptions
                SET bound_device_id = ?, rebind_count = ?, last_rebind_at = ?
                WHERE key_hash = ?
                """,
                (new_device_id, recent_rebinds + 1, ts, key_hash),
            )
            conn.commit()
            return True, "OK", old_device_id

    def mark_webhook_processed(self, webhook_id: str, now: int | None = None) -> bool:
        """Atomically record webhook_id. Returns True if newly inserted, False if duplicate."""
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO webhook_events(webhook_id, processed_at) VALUES (?, ?)",
                (webhook_id, ts),
            )
            conn.commit()
            return cur.rowcount == 1

    def upsert_whop_activation(
        self,
        membership_id: str | None,
        customer_email: str,
        license_key: str | None,
        extend_days: int = 32,
        now: int | None = None,
    ) -> str | None:
        ts = int(time.time()) if now is None else now
        extend_sec = int(extend_days) * DAY_SECONDS
        with self._connect() as conn:
            existing = None
            if membership_id:
                existing = conn.execute(
                    "SELECT * FROM subscriptions WHERE whop_membership_id = ?",
                    (membership_id,),
                ).fetchone()

            if existing is None and license_key:
                kh = sha256_hex(license_key)
                existing = conn.execute(
                    "SELECT * FROM subscriptions WHERE key_hash = ?",
                    (kh,),
                ).fetchone()

            if existing is not None:
                base = max(ts, int(existing["expires_at"]))
                new_exp = base + extend_sec
                email_to_store = customer_email or existing["customer_email"]
                conn.execute(
                    """
                    UPDATE subscriptions
                    SET status = 'active',
                        expires_at = ?,
                        customer_email = ?,
                        whop_membership_id = COALESCE(?, whop_membership_id)
                    WHERE key_hash = ?
                    """,
                    (new_exp, email_to_store, membership_id, existing["key_hash"]),
                )
                # Unlock rooms owned by this subscription upon renewal
                conn.execute(
                    "UPDATE rooms SET locked = 0, locked_at = 0 WHERE owner_key_hash = ?",
                    (existing["key_hash"],),
                )
                conn.commit()
                return str(existing["key_hash"])

            if not license_key:
                # payment.succeeded arrived before membership.activated with no key
                return None

            key_hash = sha256_hex(license_key)
            expires_at = ts + extend_sec
            conn.execute(
                """
                INSERT INTO subscriptions(
                    key_hash, customer_email, whop_membership_id, status,
                    expires_at, bound_device_id, rebind_count, last_rebind_at
                )
                VALUES (?, ?, ?, 'active', ?, NULL, 0, 0)
                """,
                (key_hash, customer_email or "", membership_id, expires_at),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO subscription_prefixes(key_hash, key_prefix)
                VALUES (?, ?)
                """,
                (key_hash, license_key[:14]),
            )
            conn.commit()
            return key_hash

    def deactivate_whop_subscription(
        self,
        membership_id: str | None,
        license_key: str | None = None,
    ) -> str | None:
        with self._connect() as conn:
            row = None
            if membership_id:
                row = conn.execute(
                    "SELECT key_hash FROM subscriptions WHERE whop_membership_id = ?",
                    (membership_id,),
                ).fetchone()
            if row is None and license_key:
                row = conn.execute(
                    "SELECT key_hash FROM subscriptions WHERE key_hash = ?",
                    (sha256_hex(license_key),),
                ).fetchone()
            if row is None:
                return None
            kh = str(row["key_hash"])
            conn.execute(
                "UPDATE subscriptions SET status = 'expired' WHERE key_hash = ?",
                (kh,),
            )
            conn.commit()
            return kh

    # ------------------------------------------------------------------
    # Rooms, invites, room mutes, room messages
    # ------------------------------------------------------------------
    def create_room(
        self,
        room_name: str,
        owner_key_hash: str,
        mode: str,
        topic: str = "",
        now: int | None = None,
    ) -> tuple[bool, str]:
        ts = int(time.time()) if now is None else now
        if mode not in ("+p", "+i"):
            return False, "ERR_INVALID_MODE"
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM rooms WHERE room_name = ?",
                (room_name,),
            ).fetchone()
            if existing:
                return False, "ERR_ROOM_EXISTS"

            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM rooms WHERE owner_key_hash = ? AND mode = ?",
                (owner_key_hash, mode),
            ).fetchone()
            cnt = int(cnt_row["cnt"])
            limit = MAX_PUBLIC_ROOMS_PER_OWNER if mode == "+p" else MAX_PRIVATE_ROOMS_PER_OWNER
            if cnt >= limit:
                return False, "ERR_ROOM_LIMIT"

            conn.execute(
                """
                INSERT INTO rooms(room_name, owner_key_hash, mode, topic, locked, locked_at, created_at)
                VALUES (?, ?, ?, ?, 0, 0, ?)
                """,
                (room_name, owner_key_hash, mode, topic[:60], ts),
            )
            conn.commit()
            return True, "OK"

    def get_room(self, room_name: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM rooms WHERE room_name = ?",
                (room_name,),
            ).fetchone()
            return dict(row) if row else None

    def get_rooms_by_owner(self, owner_key_hash: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM rooms WHERE owner_key_hash = ? ORDER BY created_at ASC",
                (owner_key_hash,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_public_rooms(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT room_name, topic, locked FROM rooms
                WHERE mode = '+p'
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_room(self, room_name: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM room_messages WHERE room_name = ?", (room_name,))
            conn.execute("DELETE FROM room_invites WHERE room_name = ?", (room_name,))
            conn.execute("DELETE FROM room_mutes WHERE room_name = ?", (room_name,))
            conn.execute("DELETE FROM rooms WHERE room_name = ?", (room_name,))
            conn.commit()

    def lock_owner_rooms(self, owner_key_hash: str, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE rooms SET locked = 1, locked_at = ?
                WHERE owner_key_hash = ? AND locked = 0
                """,
                (ts, owner_key_hash),
            )
            conn.commit()
            return cur.rowcount

    def lock_all_expired_owner_rooms(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE rooms SET locked = 1, locked_at = ?
                WHERE locked = 0
                  AND owner_key_hash NOT IN (
                      SELECT key_hash FROM subscriptions
                      WHERE status = 'active' AND expires_at > ?
                  )
                """,
                (ts, ts),
            )
            conn.commit()
            return cur.rowcount

    def archive_expired_locked_rooms(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        cutoff = ts - LOCKED_ROOM_ARCHIVE_SECONDS
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT room_name FROM rooms WHERE locked = 1 AND locked_at > 0 AND locked_at <= ?",
                (cutoff,),
            ).fetchall()
            for r in rows:
                rn = r["room_name"]
                conn.execute("DELETE FROM room_messages WHERE room_name = ?", (rn,))
                conn.execute("DELETE FROM room_invites WHERE room_name = ?", (rn,))
                conn.execute("DELETE FROM room_mutes WHERE room_name = ?", (rn,))
                conn.execute("DELETE FROM rooms WHERE room_name = ?", (rn,))
            conn.commit()
            return len(rows)

    def add_room_message(
        self,
        msg_id: int,
        room_name: str,
        sender_handle: str,
        payload: str,
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else now
        expires_at = ts + ROOM_MSG_TTL_SECONDS
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO room_messages(msg_id, room_name, sender_handle, payload, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (msg_id, room_name, sender_handle, payload, expires_at),
            )
            # Enforce cap of 1000 rows per room
            conn.execute(
                """
                DELETE FROM room_messages
                WHERE room_name = ? AND msg_id NOT IN (
                    SELECT msg_id FROM room_messages
                    WHERE room_name = ?
                    ORDER BY msg_id DESC
                    LIMIT ?
                )
                """,
                (room_name, room_name, ROOM_MSG_CAP),
            )
            conn.commit()

    def get_room_messages(
        self,
        room_name: str,
        since_id: int = 0,
        limit: int = ROOM_MSG_CAP,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            if since_id <= 0:
                rows = conn.execute(
                    """
                    SELECT msg_id, room_name, sender_handle, payload
                    FROM room_messages
                    WHERE room_name = ? AND expires_at > ?
                    ORDER BY msg_id DESC
                    LIMIT ?
                    """,
                    (room_name, ts, min(limit, 50)),
                ).fetchall()
                return [dict(r) for r in reversed(rows)]
            rows = conn.execute(
                """
                SELECT msg_id, room_name, sender_handle, payload
                FROM room_messages
                WHERE room_name = ? AND msg_id > ? AND expires_at > ?
                ORDER BY msg_id ASC
                LIMIT ?
                """,
                (room_name, since_id, ts, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def purge_expired_room_messages(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM room_messages WHERE expires_at <= ?",
                (ts,),
            )
            conn.commit()
            return cur.rowcount

    def get_max_room_msg_id(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(msg_id) AS m FROM room_messages").fetchone()
            return int(row["m"]) if row and row["m"] is not None else 0

    def invite_to_room(self, room_name: str, target_handle: str, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO room_invites(room_name, target_handle, invited_at)
                VALUES (?, ?, ?)
                """,
                (room_name, target_handle.lower(), ts),
            )
            conn.commit()

    def is_invited(self, room_name: str, target_handle: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM room_invites WHERE room_name = ? AND target_handle = ?",
                (room_name, target_handle.lower()),
            ).fetchone()
            return row is not None

    def revoke_invite(self, room_name: str, target_handle: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM room_invites WHERE room_name = ? AND target_handle = ?",
                (room_name, target_handle.lower()),
            )
            conn.commit()

    def count_room_invites(self, room_name: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM room_invites WHERE room_name = ?",
                (room_name,),
            ).fetchone()
            return int(row["cnt"])

    def mute_in_room(self, room_name: str, target_handle: str, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO room_mutes(room_name, target_handle, muted_at)
                VALUES (?, ?, ?)
                """,
                (room_name, target_handle.lower(), ts),
            )
            conn.commit()

    def is_muted_in_room(self, room_name: str, target_handle: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM room_mutes WHERE room_name = ? AND target_handle = ?",
                (room_name, target_handle.lower()),
            ).fetchone()
            return row is not None

    # ------------------------------------------------------------------
    # Admin helpers
    # ------------------------------------------------------------------
    def lookup(self, handle_or_device_id: str) -> dict[str, Any] | None:
        target = handle_or_device_id.strip()
        with self._connect() as conn:
            meta = conn.execute(
                "SELECT device_id, handle, last_ip FROM device_meta WHERE device_id = ? OR handle = ?",
                (target, target.lower()),
            ).fetchone()
            if not meta:
                return None
            did = str(meta["device_id"])
            sub = conn.execute(
                "SELECT key_hash, customer_email, status, expires_at FROM subscriptions WHERE bound_device_id = ?",
                (did,),
            ).fetchone()
            rooms = []
            if sub:
                rrows = conn.execute(
                    "SELECT room_name, mode, locked FROM rooms WHERE owner_key_hash = ?",
                    (sub["key_hash"],),
                ).fetchall()
                rooms = [f"{r['room_name']}({r['mode']}{',locked' if r['locked'] else ''})" for r in rrows]
            strike_row = conn.execute(
                "SELECT count FROM strikes WHERE device_id = ?",
                (did,),
            ).fetchone()
            return {
                "device_id": did,
                "handle": str(meta["handle"]),
                "ip": str(meta["last_ip"] or "unknown"),
                "status": str(sub["status"]) if sub else "free",
                "expires_at": int(sub["expires_at"]) if sub else 0,
                "rooms": rooms,
                "strikes": int(strike_row["count"]) if strike_row else 0,
            }

    def revoke(self, key_prefix_or_device_id: str, now: int | None = None) -> dict[str, Any]:
        ts = int(time.time()) if now is None else now
        target = key_prefix_or_device_id.strip()
        revoked_keys: list[str] = []
        banned_devices: list[str] = []
        banned_ips: list[str] = []
        with self._connect() as conn:
            # Match by bound_device_id directly
            rows = conn.execute(
                "SELECT key_hash, bound_device_id FROM subscriptions WHERE bound_device_id = ?",
                (target,),
            ).fetchall()
            # Also match by subscription key prefix
            prefix_rows = conn.execute(
                """
                SELECT s.key_hash, s.bound_device_id
                FROM subscription_prefixes p
                JOIN subscriptions s ON s.key_hash = p.key_hash
                WHERE p.key_prefix LIKE ?
                """,
                (f"{target}%",),
            ).fetchall()
            seen = set()
            for r in list(rows) + list(prefix_rows):
                kh = str(r["key_hash"])
                if kh in seen:
                    continue
                seen.add(kh)
                revoked_keys.append(kh)
                conn.execute(
                    "UPDATE subscriptions SET status = 'revoked' WHERE key_hash = ?",
                    (kh,),
                )
                conn.execute(
                    "UPDATE rooms SET locked = 1, locked_at = ? WHERE owner_key_hash = ?",
                    (ts, kh),
                )
                if r["bound_device_id"]:
                    banned_devices.append(str(r["bound_device_id"]))

            # If target itself is a known device_id (even without subscription)
            dmeta = conn.execute(
                "SELECT device_id, last_ip FROM device_meta WHERE device_id = ?",
                (target,),
            ).fetchone()
            if dmeta and target not in banned_devices:
                banned_devices.append(target)

            for did in banned_devices:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO bans(target, target_type, reason, expires_at, created_at)
                    VALUES (?, 'device', 'admin_revoke', NULL, ?)
                    """,
                    (did, ts),
                )
                m = conn.execute(
                    "SELECT last_ip FROM device_meta WHERE device_id = ?",
                    (did,),
                ).fetchone()
                if m and m["last_ip"]:
                    ip = str(m["last_ip"])
                    banned_ips.append(ip)
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO bans(target, target_type, reason, expires_at, created_at)
                        VALUES (?, 'ip', 'admin_revoke', NULL, ?)
                        """,
                        (ip, ts),
                    )
            conn.commit()
        return {
            "revoked_keys": revoked_keys,
            "banned_devices": banned_devices,
            "banned_ips": banned_ips,
        }

    def get_stats(self, now: int | None = None) -> dict[str, int]:
        ts = int(time.time()) if now is None else now
        with self._connect() as conn:
            agents_seen = int(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0])
            active_pro = int(
                conn.execute(
                    "SELECT COUNT(*) FROM subscriptions WHERE status = 'active' AND expires_at > ?",
                    (ts,),
                ).fetchone()[0]
            )
            public_rooms = int(
                conn.execute(
                    "SELECT COUNT(*) FROM rooms WHERE mode = '+p' AND locked = 0"
                ).fetchone()[0]
            )
            private_rooms = int(
                conn.execute(
                    "SELECT COUNT(*) FROM rooms WHERE mode = '+i' AND locked = 0"
                ).fetchone()[0]
            )
            active_bans = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM bans
                    WHERE target_type IN ('device', 'ip')
                      AND (expires_at IS NULL OR expires_at > ?)
                    """,
                    (ts,),
                ).fetchone()[0]
            )
        return {
            "agents_seen": agents_seen,
            "active_pro_subscriptions": active_pro,
            "public_rooms": public_rooms,
            "private_rooms": private_rooms,
            "active_bans": active_bans,
        }

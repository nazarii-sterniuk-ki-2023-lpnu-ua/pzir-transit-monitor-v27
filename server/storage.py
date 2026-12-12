from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from server.policy import TransitState


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Storage:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    value REAL NOT NULL,
                    unit TEXT NOT NULL,
                    source TEXT NOT NULL,
                    led_state INTEGER
                );

                CREATE TABLE IF NOT EXISTS device_state (
                    device_id TEXT PRIMARY KEY,
                    alarm_on INTEGER NOT NULL DEFAULT 0,
                    accumulated_violation_s REAL NOT NULL DEFAULT 0.0,
                    recovery_streak INTEGER NOT NULL DEFAULT 0,
                    last_observed_iso TEXT,
                    last_value REAL,
                    last_was_hot INTEGER NOT NULL DEFAULT 0,
                    reported_led_state INTEGER,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    ack_at TEXT,
                    ack_led_state INTEGER
                );

                CREATE TABLE IF NOT EXISTS rejected_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    raw_payload TEXT NOT NULL
                );
                """
            )

    def insert_event(self, event: dict[str, Any], received_at: str | None = None) -> bool:
        rx_iso = received_at or utc_now_iso()
        led_val = None if event.get("led_state") is None else int(bool(event["led_state"]))
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    event_id, device_id, observed_at, received_at, metric, value, unit, source, led_state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["device_id"],
                    event["observed_at"],
                    rx_iso,
                    event["metric"],
                    event["value"],
                    event["unit"],
                    event["source"],
                    led_val,
                ),
            )
            return cur.rowcount == 1

    def load_state(self, device_id: str) -> TransitState:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM device_state WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row is None:
                return TransitState()
            return TransitState(
                alarm_on=bool(row["alarm_on"]),
                accumulated_violation_s=float(row["accumulated_violation_s"]),
                recovery_streak=int(row["recovery_streak"]),
                last_observed_iso=row["last_observed_iso"],
                last_value=float(row["last_value"]) if row["last_value"] is not None else None,
                last_was_hot=bool(row["last_was_hot"]),
            )

    def save_state(
        self,
        device_id: str,
        state: TransitState,
        reported_led_state: bool | None = None,
    ) -> None:
        led_int = None if reported_led_state is None else int(bool(reported_led_state))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO device_state (
                    device_id, alarm_on, accumulated_violation_s, recovery_streak,
                    last_observed_iso, last_value, last_was_hot, reported_led_state, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    alarm_on = excluded.alarm_on,
                    accumulated_violation_s = excluded.accumulated_violation_s,
                    recovery_streak = excluded.recovery_streak,
                    last_observed_iso = excluded.last_observed_iso,
                    last_value = excluded.last_value,
                    last_was_hot = excluded.last_was_hot,
                    reported_led_state = COALESCE(excluded.reported_led_state, device_state.reported_led_state),
                    updated_at = excluded.updated_at
                """,
                (
                    device_id,
                    int(state.alarm_on),
                    state.accumulated_violation_s,
                    state.recovery_streak,
                    state.last_observed_iso,
                    state.last_value,
                    int(state.last_was_hot),
                    led_int,
                    utc_now_iso(),
                ),
            )

    def save_command(
        self,
        command_id: str,
        device_id: str,
        action: str,
        status: str,
        issued_at: str,
        expires_at: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO commands (command_id, device_id, action, status, issued_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (command_id, device_id, action, status, issued_at, expires_at),
            )

    def get_command(self, command_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE command_id = ?",
                (command_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def has_pending_command(self, device_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM commands WHERE device_id = ? AND status = 'sent' LIMIT 1",
                (device_id,),
            ).fetchone()
            return row is not None

    def apply_command_ack(
        self,
        command_id: str,
        ack_at: str,
        led_state: bool,
        expected_led_state: bool,
    ) -> tuple[bool, str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, action FROM commands WHERE command_id = ?",
                (command_id,),
            ).fetchone()
            if row is None:
                return False, "unknown_command"
            if row["status"] != "sent":
                return False, f"invalid_status:{row['status']}"
            if led_state != expected_led_state:
                conn.execute(
                    "UPDATE commands SET ack_at = ?, ack_led_state = ? WHERE command_id = ?",
                    (ack_at, int(led_state), command_id),
                )
                return False, f"led_state_mismatch:expected={expected_led_state},actual={led_state}"

            cur = conn.execute(
                """
                UPDATE commands
                SET status = 'applied', ack_at = ?, ack_led_state = ?
                WHERE command_id = ? AND status = 'sent'
                """,
                (ack_at, int(led_state), command_id),
            )
            return (cur.rowcount == 1), "applied"

    def mark_command_unknown(
        self,
        command_id: str,
        ack_at: str | None = None,
        ack_led_state: bool | None = None,
    ) -> bool:
        led_int = None if ack_led_state is None else int(bool(ack_led_state))
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE commands
                SET status = 'unknown',
                    ack_at = COALESCE(?, ack_at),
                    ack_led_state = COALESCE(?, ack_led_state)
                WHERE command_id = ? AND status = 'sent'
                """,
                (ack_at, led_int, command_id),
            )
            return cur.rowcount == 1

    def expire_overdue_commands(self, now_iso: str | None = None) -> list[str]:
        ref_iso = now_iso or utc_now_iso()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT command_id FROM commands WHERE status = 'sent' AND expires_at < ?",
                (ref_iso,),
            ).fetchall()
            expired_ids = [str(r["command_id"]) for r in rows]
            if expired_ids:
                conn.executemany(
                    "UPDATE commands SET status = 'unknown' WHERE command_id = ? AND status = 'sent'",
                    [(cid,) for cid in expired_ids],
                )
            return expired_ids

    def record_rejected(self, topic: str, reason: str, raw_payload: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rejected_events (received_at, topic, reason, raw_payload)
                VALUES (?, ?, ?, ?)
                """,
                (utc_now_iso(), topic, reason, raw_payload),
            )

    def get_rejected_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM rejected_events").fetchone()
            return int(row["cnt"]) if row else 0

    def get_latest_event(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM events
                WHERE device_id = ?
                ORDER BY observed_at DESC, rowid DESC
                LIMIT 1
                """,
                (device_id,),
            ).fetchone()
            if row is None:
                return None
            item = dict(row)
            if item["led_state"] is not None:
                item["led_state"] = bool(item["led_state"])
            return item

    def get_recent_events(self, device_id: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM events
                WHERE device_id = ?
                ORDER BY observed_at DESC, rowid DESC
                LIMIT ?
                """,
                (device_id, limit),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d["led_state"] is not None:
                    d["led_state"] = bool(d["led_state"])
                result.append(d)
            return result

    def get_recent_commands(self, device_id: str, limit: int = 15) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM commands
                WHERE device_id = ?
                ORDER BY issued_at DESC, rowid DESC
                LIMIT ?
                """,
                (device_id, limit),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d["ack_led_state"] is not None:
                    d["ack_led_state"] = bool(d["ack_led_state"])
                result.append(d)
            return result

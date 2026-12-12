from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

try:
    import psycopg
    from psycopg.rows import dict_row
except ModuleNotFoundError:
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

from server.policy import TransitState


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Storage:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        raw_url = os.getenv("DATABASE_URL", "").strip()
        if raw_url.startswith("postgres://"):
            raw_url = "postgresql://" + raw_url[len("postgres://") :]
        self.database_url = raw_url
        self._use_pg = bool(self.database_url)
        self._ph = "%s" if self._use_pg else "?"

        if self._use_pg and psycopg is None:
            raise RuntimeError(
                "Задано DATABASE_URL, але бібліотека psycopg не встановлена. "
                "Додайте psycopg[binary]>=3.1.18 у requirements.txt."
            )

        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        if self._use_pg:
            conn = psycopg.connect(
                self.database_url,
                row_factory=dict_row,
                connect_timeout=10,
            )
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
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
        if self._use_pg:
            statements = (
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    value DOUBLE PRECISION NOT NULL,
                    unit TEXT NOT NULL,
                    source TEXT NOT NULL,
                    led_state INTEGER
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS device_state (
                    device_id TEXT PRIMARY KEY,
                    alarm_on INTEGER NOT NULL DEFAULT 0,
                    accumulated_violation_s DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    recovery_streak INTEGER NOT NULL DEFAULT 0,
                    last_observed_iso TEXT,
                    last_value DOUBLE PRECISION,
                    last_was_hot INTEGER NOT NULL DEFAULT 0,
                    reported_led_state INTEGER,
                    updated_at TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    ack_at TEXT,
                    ack_led_state INTEGER
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS rejected_events (
                    id BIGSERIAL PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    raw_payload TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    logged_at TEXT NOT NULL,
                    observed_at TEXT,
                    device_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    temp_c DOUBLE PRECISION,
                    accumulated_s DOUBLE PRECISION,
                    target_s DOUBLE PRECISION,
                    led_state INTEGER,
                    details TEXT NOT NULL
                )
                """,
            )
        else:
            statements = (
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
                )
                """,
                """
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
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    ack_at TEXT,
                    ack_led_state INTEGER
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS rejected_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    raw_payload TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    logged_at TEXT NOT NULL,
                    observed_at TEXT,
                    device_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    temp_c REAL,
                    accumulated_s REAL,
                    target_s REAL,
                    led_state INTEGER,
                    details TEXT NOT NULL
                )
                """,
            )

        with self._connect() as conn:
            for stmt in statements:
                conn.execute(stmt)

    def append_audit_log(
        self,
        device_id: str,
        stage: str,
        correlation_id: str,
        details: str,
        observed_at: str | None = None,
        temp_c: float | None = None,
        accumulated_s: float | None = None,
        target_s: float | None = None,
        led_state: bool | None = None,
        logged_at: str | None = None,
    ) -> None:
        ts = logged_at or utc_now_iso()
        led_int = None if led_state is None else int(bool(led_state))
        p = self._ph
        with self._connect() as conn:
            conn.execute(
                f"""
                INSERT INTO audit_logs (
                    logged_at, observed_at, device_id, stage, correlation_id,
                    temp_c, accumulated_s, target_s, led_state, details
                ) VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
                """,
                (
                    ts,
                    observed_at,
                    device_id,
                    stage,
                    correlation_id,
                    temp_c,
                    accumulated_s,
                    target_s,
                    led_int,
                    details,
                ),
            )

    def get_recent_logs(self, device_id: str, limit: int = 10) -> list[dict[str, Any]]:
        p = self._ph
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM audit_logs
                WHERE device_id = {p}
                ORDER BY id DESC
                LIMIT {p}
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

    def get_all_logs(self, device_id: str, skip_latest: int = 0) -> list[dict[str, Any]]:
        p = self._ph
        with self._connect() as conn:
            if skip_latest > 0:
                rows = conn.execute(
                    f"""
                    SELECT * FROM audit_logs
                    WHERE device_id = {p}
                      AND id NOT IN (
                          SELECT id FROM audit_logs
                          WHERE device_id = {p}
                          ORDER BY id DESC
                          LIMIT {p}
                      )
                    ORDER BY id ASC
                    """,
                    (device_id, device_id, skip_latest),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT * FROM audit_logs
                    WHERE device_id = {p}
                    ORDER BY id ASC
                    """,
                    (device_id,),
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d["led_state"] is not None:
                    d["led_state"] = bool(d["led_state"])
                result.append(d)
            return result

    def insert_event(self, event: dict[str, Any], received_at: str | None = None) -> bool:
        rx_iso = received_at or utc_now_iso()
        led_val = None if event.get("led_state") is None else int(bool(event["led_state"]))
        p = self._ph
        if self._use_pg:
            sql = f"""
                INSERT INTO events (
                    event_id, device_id, observed_at, received_at, metric, value, unit, source, led_state
                ) VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
                ON CONFLICT (event_id) DO NOTHING
            """
        else:
            sql = f"""
                INSERT OR IGNORE INTO events (
                    event_id, device_id, observed_at, received_at, metric, value, unit, source, led_state
                ) VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
            """
        with self._connect() as conn:
            cur = conn.execute(
                sql,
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
        p = self._ph
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT * FROM device_state WHERE device_id = {p}",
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
        p = self._ph
        with self._connect() as conn:
            conn.execute(
                f"""
                INSERT INTO device_state (
                    device_id, alarm_on, accumulated_violation_s, recovery_streak,
                    last_observed_iso, last_value, last_was_hot, reported_led_state, updated_at
                ) VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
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
        p = self._ph
        with self._connect() as conn:
            conn.execute(
                f"""
                INSERT INTO commands (command_id, device_id, action, status, issued_at, expires_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p})
                """,
                (command_id, device_id, action, status, issued_at, expires_at),
            )

    def get_command(self, command_id: str) -> dict[str, Any] | None:
        p = self._ph
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT * FROM commands WHERE command_id = {p}",
                (command_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def has_pending_command(self, device_id: str) -> bool:
        p = self._ph
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT 1 AS ok FROM commands WHERE device_id = {p} AND status = 'sent' LIMIT 1",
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
        p = self._ph
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT status, action FROM commands WHERE command_id = {p}",
                (command_id,),
            ).fetchone()
            if row is None:
                return False, "unknown_command"
            if row["status"] != "sent":
                return False, f"invalid_status:{row['status']}"
            if led_state != expected_led_state:
                conn.execute(
                    f"UPDATE commands SET ack_at = {p}, ack_led_state = {p} WHERE command_id = {p}",
                    (ack_at, int(led_state), command_id),
                )
                return False, f"led_state_mismatch:expected={expected_led_state},actual={led_state}"

            cur = conn.execute(
                f"""
                UPDATE commands
                SET status = 'applied', ack_at = {p}, ack_led_state = {p}
                WHERE command_id = {p} AND status = 'sent'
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
        p = self._ph
        with self._connect() as conn:
            cur = conn.execute(
                f"""
                UPDATE commands
                SET status = 'unknown',
                    ack_at = COALESCE({p}, ack_at),
                    ack_led_state = COALESCE({p}, ack_led_state)
                WHERE command_id = {p} AND status = 'sent'
                """,
                (ack_at, led_int, command_id),
            )
            return cur.rowcount == 1

    def expire_overdue_commands(self, now_iso: str | None = None) -> list[str]:
        ref_iso = now_iso or utc_now_iso()
        p = self._ph
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT command_id FROM commands WHERE status = 'sent' AND expires_at < {p}",
                (ref_iso,),
            ).fetchall()
            expired_ids = [str(r["command_id"]) for r in rows]
            for cid in expired_ids:
                conn.execute(
                    f"UPDATE commands SET status = 'unknown' WHERE command_id = {p} AND status = 'sent'",
                    (cid,),
                )
            return expired_ids

    def record_rejected(self, topic: str, reason: str, raw_payload: str) -> None:
        p = self._ph
        with self._connect() as conn:
            conn.execute(
                f"""
                INSERT INTO rejected_events (received_at, topic, reason, raw_payload)
                VALUES ({p}, {p}, {p}, {p})
                """,
                (utc_now_iso(), topic, reason, raw_payload),
            )

    def get_rejected_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM rejected_events").fetchone()
            return int(row["cnt"]) if row else 0

    def get_latest_event(self, device_id: str) -> dict[str, Any] | None:
        p = self._ph
        order_clause = (
            "observed_at DESC, received_at DESC, event_id DESC"
            if self._use_pg
            else "observed_at DESC, rowid DESC"
        )
        with self._connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM events
                WHERE device_id = {p}
                ORDER BY {order_clause}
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

    def get_recent_events(self, device_id: str, limit: int = 10) -> list[dict[str, Any]]:
        p = self._ph
        order_clause = (
            "observed_at DESC, received_at DESC, event_id DESC"
            if self._use_pg
            else "observed_at DESC, rowid DESC"
        )
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM events
                WHERE device_id = {p}
                ORDER BY {order_clause}
                LIMIT {p}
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

    def get_recent_commands(self, device_id: str, limit: int = 10) -> list[dict[str, Any]]:
        p = self._ph
        order_clause = (
            "issued_at DESC, command_id DESC"
            if self._use_pg
            else "issued_at DESC, rowid DESC"
        )
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM commands
                WHERE device_id = {p}
                ORDER BY {order_clause}
                LIMIT {p}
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
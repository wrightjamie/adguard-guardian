"""Lightweight SQLite persistence for tracked devices."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_STATUSES = ("pending", "flagged", "assigned", "ignored")


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class GuardianDB:
    """Thread-safe SQLite store for device triage state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    ip TEXT PRIMARY KEY,
                    hostname TEXT,
                    source TEXT,
                    sample_domains TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'pending',
                    assigned_group TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    notified_at TEXT,
                    seen_count INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.commit()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            domains = json.loads(data.get("sample_domains") or "[]")
            data["sample_domains"] = domains if isinstance(domains, list) else []
        except json.JSONDecodeError:
            data["sample_domains"] = []
        return data

    def upsert_seen_device(
        self,
        ip: str,
        hostname: str | None = None,
        source: str | None = None,
        sample_domains: list[str] | None = None,
    ) -> dict[str, Any]:
        """Insert a newly discovered unknown device or refresh an existing record.

        Preserves existing triage statuses (pending/flagged/ignored) and resets
        previously assigned records back to pending if the IP became unassigned again.
        """
        now = _utcnow_iso()
        new_domains = [d for d in (sample_domains or []) if d]

        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices (
                        ip, hostname, source, sample_domains, status,
                        assigned_group, first_seen, last_seen, notified_at, seen_count
                    ) VALUES (?, ?, ?, ?, 'pending', NULL, ?, ?, NULL, 1)
                    """,
                    (ip, hostname, source, json.dumps(new_domains[:5]), now, now),
                )
            else:
                merged_domains: list[str] = []
                for dom in new_domains:
                    if dom not in merged_domains:
                        merged_domains.append(dom)
                try:
                    prev_domains = json.loads(existing["sample_domains"] or "[]")
                except json.JSONDecodeError:
                    prev_domains = []
                for dom in prev_domains:
                    if dom and dom not in merged_domains:
                        merged_domains.append(dom)
                merged_domains = merged_domains[:5]

                status = existing["status"]
                assigned_group = existing["assigned_group"]
                notified_at = existing["notified_at"]
                if status == "assigned":
                    # IP was removed from AdGuard manually; surface it for triage again.
                    status = "pending"
                    assigned_group = None
                    notified_at = None

                conn.execute(
                    """
                    UPDATE devices
                    SET hostname = COALESCE(NULLIF(?, ''), hostname),
                        source = COALESCE(NULLIF(?, ''), source),
                        sample_domains = ?,
                        status = ?,
                        assigned_group = ?,
                        last_seen = ?,
                        notified_at = ?,
                        seen_count = seen_count + 1
                    WHERE ip = ?
                    """,
                    (
                        hostname or "",
                        source or "",
                        json.dumps(merged_domains),
                        status,
                        assigned_group,
                        now,
                        notified_at,
                        ip,
                    ),
                )
            conn.commit()
            row = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            assert row is not None
            return self._row_to_dict(row)

    def get_device(self, ip: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def list_devices(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM devices WHERE status = ? ORDER BY last_seen DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM devices ORDER BY last_seen DESC"
                ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def mark_notified(self, ip: str) -> None:
        now = _utcnow_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE devices SET notified_at = ? WHERE ip = ?",
                (now, ip),
            )
            conn.commit()

    def set_status(
        self,
        ip: str,
        status: str,
        assigned_group: str | None = None,
    ) -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(f"Unsupported status: {status}")
        now = _utcnow_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices (
                        ip, hostname, source, sample_domains, status,
                        assigned_group, first_seen, last_seen, notified_at, seen_count
                    ) VALUES (?, NULL, 'manual', '[]', ?, ?, ?, ?, NULL, 1)
                    """,
                    (ip, status, assigned_group, now, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE devices
                    SET status = ?,
                        assigned_group = ?,
                        last_seen = ?
                    WHERE ip = ?
                    """,
                    (status, assigned_group, now, ip),
                )
            conn.commit()
            row = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            assert row is not None
            return self._row_to_dict(row)

    def reconcile_assigned(self, ip: str, group_name: str) -> dict[str, Any] | None:
        """Mark a previously pending/flagged device as assigned if matched in AdGuard."""
        now = _utcnow_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                return None
            if existing["status"] == "assigned" and existing["assigned_group"] == group_name:
                return self._row_to_dict(existing)
            if existing["status"] == "ignored":
                return self._row_to_dict(existing)
            conn.execute(
                """
                UPDATE devices
                SET status = 'assigned',
                    assigned_group = ?,
                    last_seen = ?
                WHERE ip = ?
                """,
                (group_name, now, ip),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_dict(row) if row is not None else None

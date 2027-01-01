"""Tests for GuardianDB SQLite state management."""

from __future__ import annotations

from pathlib import Path

from adguard_guardian.db import GuardianDB


def test_upsert_preserves_flagged_and_reopens_assigned(tmp_path: Path) -> None:
    db = GuardianDB(tmp_path / "guardian.db")

    first = db.upsert_seen_device(
        "192.168.1.42",
        hostname="ipad-mini",
        source="arp",
        sample_domains=["roblox.com"],
    )
    assert first["status"] == "pending"
    assert first["seen_count"] == 1
    assert first["sample_domains"] == ["roblox.com"]

    db.set_status("192.168.1.42", "flagged")
    refreshed = db.upsert_seen_device("192.168.1.42", sample_domains=["icloud.com"])
    assert refreshed["status"] == "flagged"
    assert refreshed["hostname"] == "ipad-mini"
    assert refreshed["seen_count"] == 2
    assert refreshed["sample_domains"] == ["icloud.com", "roblox.com"]

    reconciled = db.reconcile_assigned("192.168.1.42", "Son's Devices")
    assert reconciled is not None
    assert reconciled["status"] == "assigned"
    assert reconciled["assigned_group"] == "Son's Devices"

    # If removed from AdGuard manually, seeing it unassigned resets to pending
    db.mark_notified("192.168.1.42")
    reopened = db.upsert_seen_device("192.168.1.42", sample_domains=["youtube.com"])
    assert reopened["status"] == "pending"
    assert reopened["assigned_group"] is None
    assert reopened["notified_at"] is None


def test_ignored_device_not_reconciled(tmp_path: Path) -> None:
    db = GuardianDB(tmp_path / "guardian.db")
    db.set_status("192.168.1.99", "ignored")
    res = db.reconcile_assigned("192.168.1.99", "Trusted Devices")
    assert res is not None
    assert res["status"] == "ignored"


def test_legacy_db_migration_and_device_naming(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE devices (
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
        conn.execute(
            """
            INSERT INTO devices (ip, hostname, source, sample_domains, status, first_seen, last_seen)
            VALUES ('192.168.0.50', 'old-host', 'arp', '[]', 'pending', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
            """
        )
        conn.commit()

    db = GuardianDB(db_path)
    named = db.set_device_name("192.168.0.50", "Kitchen TV")
    assert named["display_name"] == "Kitchen TV"
    assert named["status"] == "pending"

    # Re-seeing the device never overwrites user display_name
    refreshed = db.upsert_seen_device(
        "192.168.0.50",
        mac="28:E6:A9:2C:F2:8C",
        vendor="Samsung",
        upnp_name="Samsung QN90D",
    )
    assert refreshed["display_name"] == "Kitchen TV"
    assert refreshed["vendor"] == "Samsung"
    assert refreshed["upnp_name"] == "Samsung QN90D"

    # Naming an untracked group IP preserves assigned_group
    group_dev = db.set_device_name("192.168.0.60", "NAS", assigned_group="Self-Hosted")
    assert group_dev["status"] == "assigned"
    assert group_dev["assigned_group"] == "Self-Hosted"
    assert group_dev["display_name"] == "NAS"


def test_legacy_groups_migration_and_custom_icons(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy_groups.db"
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE groups (
                slug TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                notify_action INTEGER NOT NULL DEFAULT 0,
                sort_order INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            "INSERT INTO groups (slug, name, notify_action, sort_order) VALUES ('son', 'Son''s Devices', 1, 0)"
        )
        conn.execute(
            "INSERT INTO groups (slug, name, notify_action, sort_order) VALUES ('iot', 'IoT Devices', 0, 1)"
        )
        conn.commit()

    db = GuardianDB(db_path)
    groups = {g["slug"]: g for g in db.list_groups()}
    assert groups["son"]["icon"] == "👦"
    assert groups["iot"]["icon"] == "💡"

    created = db.create_group("guests", "Guest Devices", icon="🧳")
    assert created["icon"] == "🧳"
    updated = db.update_group("guests", icon="👥")
    assert updated is not None
    assert updated["icon"] == "👥"


def test_ip_range_validation_matching_and_proposal(tmp_path: Path) -> None:
    import pytest
    from adguard_guardian.db import (
        ip_matches_range_spec,
        propose_group_for_ip,
        validate_ip_range_spec,
    )

    assert validate_ip_range_spec("192.168.0.40-49, 192.168.0.185, 10.0.0.0/24") == (
        "192.168.0.40-49, 192.168.0.185, 10.0.0.0/24"
    )
    assert validate_ip_range_spec("") == ""

    with pytest.raises(ValueError):
        validate_ip_range_spec("192.168.0.50-40")
    with pytest.raises(ValueError):
        validate_ip_range_spec("not-an-ip")

    assert ip_matches_range_spec("192.168.0.45", "192.168.0.40-49") is True
    assert ip_matches_range_spec("192.168.0.50", "192.168.0.40-49") is False
    assert ip_matches_range_spec("192.168.0.185", "192.168.0.1-19, 192.168.0.185") is True

    db = GuardianDB(tmp_path / "ranges.db")
    db.create_group("son", "Son's Devices", ip_range="192.168.0.40-49")
    db.create_group("iot", "IoT Devices", ip_range="192.168.0.70-99")
    groups = db.list_groups()

    matched = propose_group_for_ip("192.168.0.42", groups)
    assert matched is not None
    assert matched["slug"] == "son"
    assert propose_group_for_ip("192.168.0.200", groups) is None

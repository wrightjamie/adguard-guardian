"""Lightweight SQLite persistence for tracked devices, settings, and managed groups."""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adguard_guardian.config import Settings
from adguard_guardian.security import SecretBox

VALID_STATUSES = ("pending", "flagged", "assigned", "ignored")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

DEFAULT_GROUP_ICONS: dict[str, str] = {
    "son": "👦",
    "daughter": "👧",
    "trusted": "🛡️",
    "tvs": "📺",
    "iot": "💡",
    "self-hosted": "🖥️",
    "guests": "👥",
}


def default_icon_for_group(slug: str, name: str = "") -> str:
    """Return a sensible default emoji icon for a group slug or display name."""
    cleaned_slug = (slug or "").strip().lower()
    if cleaned_slug in DEFAULT_GROUP_ICONS:
        return DEFAULT_GROUP_ICONS[cleaned_slug]
    lower_name = (name or "").strip().lower()
    if any(k in lower_name for k in ("son", "boy")):
        return "👦"
    if any(k in lower_name for k in ("daughter", "girl")):
        return "👧"
    if any(k in lower_name for k in ("trust", "parent")):
        return "🛡️"
    if any(k in lower_name for k in ("tv", "media")):
        return "📺"
    if any(k in lower_name for k in ("iot", "smart")):
        return "💡"
    if any(k in lower_name for k in ("self", "server", "nas", "homelab")):
        return "🖥️"
    if any(k in lower_name for k in ("guest", "visitor")):
        return "👥"
    return "📁"


def _parse_range_token(token: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse a single IP, CIDR, ``start-end``, or ``a.b.c.start-end`` token."""
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("Empty IP range token.")

    if "/" in cleaned:
        net = ipaddress.ip_network(cleaned, strict=False)
        return net.network_address, net.broadcast_address

    if "-" in cleaned:
        left, right = cleaned.split("-", 1)
        start_ip = ipaddress.ip_address(left.strip())
        right_str = right.strip()
        if right_str.isdigit() and isinstance(start_ip, ipaddress.IPv4Address):
            end_octet = int(right_str)
            if not 0 <= end_octet <= 255:
                raise ValueError(f"Invalid IPv4 octet in range: {cleaned!r}")
            octets = str(start_ip).split(".")
            end_ip = ipaddress.ip_address(f"{octets[0]}.{octets[1]}.{octets[2]}.{end_octet}")
        else:
            end_ip = ipaddress.ip_address(right_str)
        if type(start_ip) is not type(end_ip):
            raise ValueError(f"Mixed IPv4/IPv6 in range: {cleaned!r}")
        if int(start_ip) > int(end_ip):
            raise ValueError(f"Range start is greater than end: {cleaned!r}")
        return start_ip, end_ip

    single = ipaddress.ip_address(cleaned)
    return single, single


def validate_ip_range_spec(raw: str) -> str:
    """Validate and normalize a comma-separated IP range specification."""
    tokens = [part.strip() for part in str(raw or "").split(",") if part.strip()]
    if not tokens:
        return ""
    for token in tokens:
        try:
            _parse_range_token(token)
        except ValueError as exc:
            raise ValueError(
                f"Invalid IP range '{token}'. Use an IP, CIDR (192.168.0.64/28), or range (192.168.0.40-49)."
            ) from exc
    return ", ".join(tokens)


def ip_matches_range_spec(ip: str, spec: str) -> bool:
    """Return True if ``ip`` falls within any token in ``spec``."""
    if not spec or not spec.strip():
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    for token in spec.split(","):
        cleaned = token.strip()
        if not cleaned:
            continue
        try:
            start_ip, end_ip = _parse_range_token(cleaned)
        except ValueError:
            continue
        if type(addr) is type(start_ip) and int(start_ip) <= int(addr) <= int(end_ip):
            return True
    return False


def propose_group_for_ip(ip: str, groups: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the first configured group whose ``ip_range`` matches ``ip``."""
    for grp in groups:
        if ip_matches_range_spec(ip, str(grp.get("ip_range") or "")):
            return grp
    return None


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_slug(raw_slug: str) -> str:
    """Validate and normalize a group slug."""
    slug = raw_slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise ValueError(
            "Group slug must be 1–32 lowercase characters using letters, numbers, '-' or '_'."
        )
    return slug


@dataclass
class RuntimeConfig:
    """Effective runtime configuration (DB values merged over environment defaults)."""

    setup_complete: bool
    adguard_url: str
    adguard_username: str
    adguard_password: str
    ha_url: str
    ha_token: str
    ha_notify_services: list[str]
    poll_interval_seconds: int
    auto_create_clients: bool
    ignore_ips: set[str]
    notify_include_flag: bool
    api_key: str
    tz: str
    enable_lan_discovery: bool = True
    enable_online_oui: bool = True
    groups: list[dict[str, Any]] = field(default_factory=list)

    @property
    def groups_map(self) -> dict[str, str]:
        return {g["slug"]: g["name"] for g in self.groups}

    @property
    def name_to_slug(self) -> dict[str, str]:
        return {g["name"]: g["slug"] for g in self.groups}

    @property
    def notify_action_groups(self) -> list[str]:
        return [g["slug"] for g in self.groups if g.get("notify_action")]

    def resolve_group_name(self, group_or_slug: str) -> str:
        cleaned = group_or_slug.strip()
        if not cleaned:
            return cleaned
        return self.groups_map.get(cleaned.lower(), cleaned)

    def resolve_group_slug(self, name_or_slug: str) -> str | None:
        cleaned = name_or_slug.strip()
        if cleaned.lower() in self.groups_map:
            return cleaned.lower()
        return self.name_to_slug.get(cleaned)


class GuardianDB:
    """Thread-safe SQLite store for device triage state, encrypted config, and groups."""

    def __init__(self, db_path: Path, secret_box: SecretBox | None = None) -> None:
        self.db_path = Path(db_path)
        self.secret_box = secret_box or SecretBox(self.db_path.parent)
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
                    display_name TEXT,
                    source TEXT,
                    mac TEXT,
                    vendor TEXT,
                    upnp_name TEXT,
                    is_randomized_mac INTEGER NOT NULL DEFAULT 0,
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
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(devices)").fetchall()
            }
            migrations = [
                ("display_name", "TEXT"),
                ("mac", "TEXT"),
                ("vendor", "TEXT"),
                ("upnp_name", "TEXT"),
                ("is_randomized_mac", "INTEGER NOT NULL DEFAULT 0"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE devices ADD COLUMN {col_name} {col_def}")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oui_cache (
                    prefix TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    encrypted INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS groups (
                    slug TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    notify_action INTEGER NOT NULL DEFAULT 0,
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    icon TEXT NOT NULL DEFAULT '',
                    ip_range TEXT NOT NULL DEFAULT ''
                )
                """
            )
            group_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(groups)").fetchall()
            }
            if "icon" not in group_cols:
                conn.execute("ALTER TABLE groups ADD COLUMN icon TEXT NOT NULL DEFAULT ''")
            if "ip_range" not in group_cols:
                conn.execute("ALTER TABLE groups ADD COLUMN ip_range TEXT NOT NULL DEFAULT ''")

            for row in conn.execute("SELECT slug, name, icon FROM groups").fetchall():
                if not str(row["icon"] or "").strip():
                    conn.execute(
                        "UPDATE groups SET icon = ? WHERE slug = ?",
                        (default_icon_for_group(row["slug"], row["name"]), row["slug"]),
                    )
            conn.commit()

    # ------------------------------------------------------------------
    # Config & Admin
    # ------------------------------------------------------------------
    def get_config(self, key: str, default: str = "") -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT value, encrypted FROM app_config WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return default
        raw = str(row["value"])
        if row["encrypted"]:
            return self.secret_box.decrypt(raw)
        return raw

    def has_config(self, key: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT 1 FROM app_config WHERE key = ?", (key,)).fetchone()
        return row is not None

    def set_config(self, key: str, value: str, *, encrypted: bool = False) -> None:
        stored = self.secret_box.encrypt(value) if encrypted and value else value
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_config (key, value, encrypted)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, encrypted = excluded.encrypted
                """,
                (key, stored, 1 if encrypted else 0),
            )
            conn.commit()

    def is_setup_complete(self) -> bool:
        return self.get_config("setup_complete", "false").lower() == "true"

    def set_admin(self, username: str, password_hash: str) -> None:
        self.set_config("admin_username", username.strip())
        self.set_config("admin_password_hash", password_hash, encrypted=False)

    def get_admin(self) -> tuple[str, str] | None:
        username = self.get_config("admin_username")
        pw_hash = self.get_config("admin_password_hash")
        if not username or not pw_hash:
            return None
        return username, pw_hash

    def seed_default_groups_if_empty(self, env_settings: Settings) -> None:
        if self.is_setup_complete():
            return
        with self._lock, self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0]
            if count > 0:
                return
            notify_set = set(env_settings.notify_action_groups)
            for idx, (slug, name) in enumerate(env_settings.groups.items()):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO groups (slug, name, notify_action, sort_order, icon)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        slug,
                        name,
                        1 if slug in notify_set else 0,
                        idx,
                        default_icon_for_group(slug, name),
                    ),
                )
            conn.commit()

    def get_all_runtime_config(self, env_settings: Settings) -> RuntimeConfig:
        """Build effective runtime config by overlaying DB settings onto env defaults."""
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value, encrypted FROM app_config").fetchall()
            group_rows = conn.execute(
                "SELECT slug, name, notify_action, sort_order, icon, ip_range FROM groups ORDER BY sort_order, slug"
            ).fetchall()

        cfg_map: dict[str, str] = {}
        for row in rows:
            raw = str(row["value"])
            cfg_map[row["key"]] = self.secret_box.decrypt(raw) if row["encrypted"] else raw

        def pick(key: str, env_default: str) -> str:
            return cfg_map[key] if key in cfg_map else env_default

        def pick_bool(key: str, env_default: bool) -> bool:
            if key not in cfg_map:
                return env_default
            return cfg_map[key].lower() in ("true", "1", "yes", "on")

        def pick_int(key: str, env_default: int) -> int:
            if key not in cfg_map:
                return env_default
            try:
                return max(5, int(cfg_map[key]))
            except ValueError:
                return env_default

        notify_services_raw = pick("ha_notify_services", env_settings.ha_notify_services_raw)
        ignore_ips_raw = pick("ignore_ips", env_settings.ignore_ips_raw)
        groups = [
            {
                "slug": r["slug"],
                "name": r["name"],
                "notify_action": bool(r["notify_action"]),
                "sort_order": r["sort_order"],
                "icon": str(r["icon"] or "").strip()
                or default_icon_for_group(r["slug"], r["name"]),
                "ip_range": str(r["ip_range"] or "").strip(),
            }
            for r in group_rows
        ]

        return RuntimeConfig(
            setup_complete=cfg_map.get("setup_complete", "false").lower() == "true",
            adguard_url=pick("adguard_url", env_settings.adguard_url).strip(),
            adguard_username=pick("adguard_username", env_settings.adguard_username).strip(),
            adguard_password=pick("adguard_password", env_settings.adguard_password),
            ha_url=pick("ha_url", env_settings.ha_url).strip(),
            ha_token=pick("ha_token", env_settings.ha_token).strip(),
            ha_notify_services=[s.strip() for s in notify_services_raw.split(",") if s.strip()],
            poll_interval_seconds=pick_int(
                "poll_interval_seconds",
                env_settings.poll_interval_seconds,
            ),
            auto_create_clients=pick_bool("auto_create_clients", env_settings.auto_create_clients),
            ignore_ips={ip.strip() for ip in ignore_ips_raw.split(",") if ip.strip()},
            notify_include_flag=pick_bool("notify_include_flag", env_settings.notify_include_flag),
            api_key=pick("api_key", env_settings.guardian_api_token).strip(),
            tz=env_settings.tz,
            enable_lan_discovery=pick_bool(
                "enable_lan_discovery", env_settings.enable_lan_discovery
            ),
            enable_online_oui=pick_bool("enable_online_oui", env_settings.enable_online_oui),
            groups=groups,
        )

    # ------------------------------------------------------------------
    # Group CRUD
    # ------------------------------------------------------------------
    @staticmethod
    def _group_row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
        icon = str(r["icon"] or "").strip() or default_icon_for_group(r["slug"], r["name"])
        return {
            "slug": r["slug"],
            "name": r["name"],
            "notify_action": bool(r["notify_action"]),
            "sort_order": r["sort_order"],
            "icon": icon,
            "ip_range": str(r["ip_range"] or "").strip(),
        }

    def list_groups(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT slug, name, notify_action, sort_order, icon, ip_range FROM groups ORDER BY sort_order, slug"
            ).fetchall()
        return [self._group_row_to_dict(r) for r in rows]

    def get_group(self, slug: str) -> dict[str, Any] | None:
        cleaned = slug.strip().lower()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT slug, name, notify_action, sort_order, icon, ip_range FROM groups WHERE slug = ?",
                (cleaned,),
            ).fetchone()
        return self._group_row_to_dict(row) if row is not None else None

    def create_group(
        self,
        slug: str,
        name: str,
        *,
        notify_action: bool = False,
        sort_order: int | None = None,
        icon: str | None = None,
        ip_range: str = "",
    ) -> dict[str, Any]:
        valid_slug = validate_slug(slug)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValueError("Group name cannot be empty.")
        cleaned_icon = (icon or "").strip()[:16] or default_icon_for_group(
            valid_slug, cleaned_name
        )
        cleaned_range = validate_ip_range_spec(ip_range)

        with self._lock, self._connect() as conn:
            if sort_order is None:
                max_order = conn.execute(
                    "SELECT COALESCE(MAX(sort_order), -1) FROM groups"
                ).fetchone()[0]
                sort_order = int(max_order) + 1
            conn.execute(
                """
                INSERT INTO groups (slug, name, notify_action, sort_order, icon, ip_range)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    valid_slug,
                    cleaned_name,
                    1 if notify_action else 0,
                    sort_order,
                    cleaned_icon,
                    cleaned_range,
                ),
            )
            conn.commit()
        return {
            "slug": valid_slug,
            "name": cleaned_name,
            "notify_action": notify_action,
            "sort_order": sort_order,
            "icon": cleaned_icon,
            "ip_range": cleaned_range,
        }

    def update_group(
        self,
        slug: str,
        *,
        name: str | None = None,
        notify_action: bool | None = None,
        sort_order: int | None = None,
        icon: str | None = None,
        ip_range: str | None = None,
    ) -> dict[str, Any] | None:
        cleaned_slug = slug.strip().lower()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT slug, name, notify_action, sort_order, icon, ip_range FROM groups WHERE slug = ?",
                (cleaned_slug,),
            ).fetchone()
            if existing is None:
                return None
            new_name = name.strip() if name is not None else existing["name"]
            if not new_name:
                raise ValueError("Group name cannot be empty.")
            new_notify = (
                (1 if notify_action else 0)
                if notify_action is not None
                else existing["notify_action"]
            )
            new_order = sort_order if sort_order is not None else existing["sort_order"]
            if icon is not None:
                new_icon = icon.strip()[:16] or default_icon_for_group(cleaned_slug, new_name)
            else:
                new_icon = str(existing["icon"] or "").strip() or default_icon_for_group(
                    cleaned_slug, new_name
                )
            new_range = (
                validate_ip_range_spec(ip_range)
                if ip_range is not None
                else str(existing["ip_range"] or "").strip()
            )
            conn.execute(
                """
                UPDATE groups
                SET name = ?, notify_action = ?, sort_order = ?, icon = ?, ip_range = ?
                WHERE slug = ?
                """,
                (new_name, new_notify, new_order, new_icon, new_range, cleaned_slug),
            )
            conn.commit()
        return {
            "slug": cleaned_slug,
            "name": new_name,
            "notify_action": bool(new_notify),
            "sort_order": new_order,
            "icon": new_icon,
            "ip_range": new_range,
        }

    def delete_group(self, slug: str) -> bool:
        cleaned = slug.strip().lower()
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM groups WHERE slug = ?", (cleaned,))
            conn.commit()
            return cur.rowcount > 0

    def replace_groups(self, groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Atomically replace the entire managed groups table (used by Setup Wizard)."""
        normalized: list[tuple[str, str, int, int, str, str]] = []
        seen_slugs: set[str] = set()
        seen_names: set[str] = set()
        for idx, grp in enumerate(groups):
            slug = validate_slug(str(grp.get("slug") or ""))
            name = str(grp.get("name") or "").strip()
            if not name:
                raise ValueError("Group name cannot be empty.")
            if slug in seen_slugs:
                raise ValueError(f"Duplicate group slug: {slug}")
            if name.lower() in seen_names:
                raise ValueError(f"Duplicate group name: {name}")
            seen_slugs.add(slug)
            seen_names.add(name.lower())
            notify_action = 1 if grp.get("notify_action") else 0
            icon = str(grp.get("icon") or "").strip()[:16] or default_icon_for_group(slug, name)
            ip_range = validate_ip_range_spec(str(grp.get("ip_range") or ""))
            normalized.append((slug, name, notify_action, idx, icon, ip_range))

        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM groups")
            conn.executemany(
                """
                INSERT INTO groups (slug, name, notify_action, sort_order, icon, ip_range)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                normalized,
            )
            conn.commit()
        return self.list_groups()

    # ------------------------------------------------------------------
    # OUI Cache
    # ------------------------------------------------------------------
    def get_oui_vendor(self, prefix: str) -> str | None:
        cleaned = prefix.strip().upper()[:6]
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT vendor FROM oui_cache WHERE prefix = ?",
                (cleaned,),
            ).fetchone()
        return str(row["vendor"]) if row is not None else None

    def set_oui_vendor(self, prefix: str, vendor: str) -> None:
        cleaned = prefix.strip().upper()[:6]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oui_cache (prefix, vendor, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(prefix) DO UPDATE SET vendor = excluded.vendor, updated_at = excluded.updated_at
                """,
                (cleaned, vendor.strip(), _utcnow_iso()),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["is_randomized_mac"] = bool(data.get("is_randomized_mac"))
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
        *,
        mac: str | None = None,
        vendor: str | None = None,
        upnp_name: str | None = None,
        is_randomized_mac: bool = False,
    ) -> dict[str, Any]:
        """Insert a newly discovered unknown device or refresh an existing record."""
        now = _utcnow_iso()
        new_domains = [d for d in (sample_domains or []) if d]

        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices (
                        ip, hostname, source, mac, vendor, upnp_name, is_randomized_mac,
                        sample_domains, status, assigned_group, first_seen, last_seen,
                        notified_at, seen_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, NULL, 1)
                    """,
                    (
                        ip,
                        hostname,
                        source,
                        mac,
                        vendor,
                        upnp_name,
                        1 if is_randomized_mac else 0,
                        json.dumps(new_domains[:5]),
                        now,
                        now,
                    ),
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
                    status = "pending"
                    assigned_group = None
                    notified_at = None

                next_randomized = (
                    1 if is_randomized_mac else (int(existing["is_randomized_mac"] or 0) if not mac else 0)
                )

                conn.execute(
                    """
                    UPDATE devices
                    SET hostname = COALESCE(NULLIF(?, ''), hostname),
                        source = COALESCE(NULLIF(?, ''), source),
                        mac = COALESCE(NULLIF(?, ''), mac),
                        vendor = COALESCE(NULLIF(?, ''), vendor),
                        upnp_name = COALESCE(NULLIF(?, ''), upnp_name),
                        is_randomized_mac = ?,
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
                        mac or "",
                        vendor or "",
                        upnp_name or "",
                        next_randomized,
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

    def update_device_hints(
        self,
        ip: str,
        *,
        mac: str | None = None,
        vendor: str | None = None,
        upnp_name: str | None = None,
        is_randomized_mac: bool | None = None,
        assigned_group: str | None = None,
    ) -> dict[str, Any] | None:
        """Persist LAN discovery hints for a device without altering display_name or status."""
        if not any((mac, vendor, upnp_name, is_randomized_mac is not None)):
            return self.get_device(ip)

        now = _utcnow_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                if not assigned_group:
                    return None
                conn.execute(
                    """
                    INSERT INTO devices (
                        ip, hostname, source, mac, vendor, upnp_name, is_randomized_mac,
                        sample_domains, status, assigned_group, first_seen, last_seen,
                        notified_at, seen_count
                    ) VALUES (?, NULL, 'adguard', ?, ?, ?, ?, '[]', 'assigned', ?, ?, ?, NULL, 1)
                    """,
                    (
                        ip,
                        mac,
                        vendor,
                        upnp_name,
                        1 if is_randomized_mac else 0,
                        assigned_group,
                        now,
                        now,
                    ),
                )
            else:
                next_rand = (
                    (1 if is_randomized_mac else 0)
                    if is_randomized_mac is not None
                    else int(existing["is_randomized_mac"] or 0)
                )
                conn.execute(
                    """
                    UPDATE devices
                    SET mac = COALESCE(NULLIF(?, ''), mac),
                        vendor = COALESCE(NULLIF(?, ''), vendor),
                        upnp_name = COALESCE(NULLIF(?, ''), upnp_name),
                        is_randomized_mac = ?
                    WHERE ip = ?
                    """,
                    (mac or "", vendor or "", upnp_name or "", next_rand, ip),
                )
            conn.commit()
            row = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def set_device_name(
        self,
        ip: str,
        display_name: str | None,
        *,
        assigned_group: str | None = None,
    ) -> dict[str, Any]:
        """Set or clear the user-friendly display name for a device IP."""
        cleaned = (display_name or "").strip()[:80] or None
        now = _utcnow_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
            if existing is None:
                status = "assigned" if assigned_group else "pending"
                conn.execute(
                    """
                    INSERT INTO devices (
                        ip, hostname, display_name, source, sample_domains, status,
                        assigned_group, first_seen, last_seen, notified_at, seen_count
                    ) VALUES (?, NULL, ?, 'manual', '[]', ?, ?, ?, ?, NULL, 1)
                    """,
                    (ip, cleaned, status, assigned_group, now, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE devices
                    SET display_name = ?,
                        last_seen = ?
                    WHERE ip = ?
                    """,
                    (cleaned, now, ip),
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

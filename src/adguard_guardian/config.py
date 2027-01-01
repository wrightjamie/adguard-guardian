"""Environment-driven configuration for AdGuard Guardian."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables (or .env)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    guardian_master_key: str = Field(default="", alias="GUARDIAN_MASTER_KEY")

    adguard_url: str = Field(default="", alias="ADGUARD_URL")
    adguard_username: str = Field(default="", alias="ADGUARD_USERNAME")
    adguard_password: str = Field(default="", alias="ADGUARD_PASSWORD")

    ha_url: str = Field(default="", alias="HA_URL")
    ha_token: str = Field(default="", alias="HA_TOKEN")
    ha_notify_services_raw: str = Field(default="", alias="HA_NOTIFY_SERVICES")

    guardian_api_token: str = Field(default="", alias="GUARDIAN_API_TOKEN")
    guardian_groups_raw: str = Field(
        default="son=Son's Devices,daughter=Daughter's Devices,trusted=Trusted Devices,tvs=Smart TVs,iot=IoT Devices,self-hosted=Self-Hosted",
        alias="GUARDIAN_GROUPS",
    )
    notify_action_groups_raw: str = Field(
        default="son,daughter,trusted",
        alias="NOTIFY_ACTION_GROUPS",
    )
    notify_include_flag: bool = Field(default=True, alias="NOTIFY_INCLUDE_FLAG")

    poll_interval_seconds: int = Field(default=60, alias="POLL_INTERVAL_SECONDS", ge=5)
    auto_create_clients: bool = Field(default=True, alias="AUTO_CREATE_CLIENTS")
    ignore_ips_raw: str = Field(default="127.0.0.1,::1", alias="IGNORE_IPS")
    enable_lan_discovery: bool = Field(default=True, alias="ENABLE_LAN_DISCOVERY")
    enable_online_oui: bool = Field(default=True, alias="ENABLE_ONLINE_OUI")

    data_dir: Path = Field(default=Path("/app/data"), alias="DATA_DIR")
    tz: str = Field(default="Europe/Dublin", alias="TZ")

    @property
    def groups(self) -> dict[str, str]:
        """Return ordered mapping of lowercase slug -> AdGuard persistent client name."""
        result: dict[str, str] = {}
        for item in self.guardian_groups_raw.split(","):
            entry = item.strip()
            if not entry:
                continue
            if "=" in entry:
                slug, name = entry.split("=", 1)
                slug = slug.strip().lower()
                name = name.strip()
                if slug and name:
                    result[slug] = name
            else:
                name = entry
                slug = name.lower().replace(" ", "-")
                result[slug] = name
        return result

    @property
    def name_to_slug(self) -> dict[str, str]:
        """Reverse mapping of AdGuard persistent client name -> slug."""
        return {name: slug for slug, name in self.groups.items()}

    @property
    def notify_action_groups(self) -> list[str]:
        """Return ordered list of group slugs to show as HA notification actions."""
        configured = self.groups
        slugs: list[str] = []
        for item in self.notify_action_groups_raw.split(","):
            slug = item.strip().lower()
            if slug and slug in configured and slug not in slugs:
                slugs.append(slug)
        return slugs

    @property
    def ha_notify_services(self) -> list[str]:
        """Return list of HA notify service names (e.g. notify.mobile_app_phone)."""
        return [s.strip() for s in self.ha_notify_services_raw.split(",") if s.strip()]

    @property
    def ignore_ips(self) -> set[str]:
        """Return set of IP strings to ignore during network polling."""
        return {ip.strip() for ip in self.ignore_ips_raw.split(",") if ip.strip()}

    @property
    def db_path(self) -> Path:
        """Path to the SQLite database file."""
        return self.data_dir / "guardian.db"

    def resolve_group_name(self, group_or_slug: str) -> str:
        """Map a configured slug (case-insensitive) to its AdGuard client name.

        If no slug matches, returns the stripped input so callers can also address
        AdGuard persistent clients directly by their full display name.
        """
        cleaned = group_or_slug.strip()
        if not cleaned:
            return cleaned
        return self.groups.get(cleaned.lower(), cleaned)

    def resolve_group_slug(self, name_or_slug: str) -> str | None:
        """Return the configured slug for a client name or slug, if configured."""
        cleaned = name_or_slug.strip()
        if cleaned.lower() in self.groups:
            return cleaned.lower()
        return self.name_to_slug.get(cleaned)

    def short_label(self, slug: str) -> str:
        """Build a concise notification button label from a group slug."""
        return slug.replace("_", " ").replace("-", " ").title()

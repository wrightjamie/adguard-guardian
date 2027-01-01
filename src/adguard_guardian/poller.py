"""Background poller discovering unknown devices from AdGuard Home."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from adguard_guardian.adguard import AdGuardClient, AdGuardError, is_ip_known
from adguard_guardian.config import Settings
from adguard_guardian.db import GuardianDB
from adguard_guardian.discovery import LanDiscoveryService
from adguard_guardian.ha import HomeAssistantNotifier

logger = logging.getLogger(__name__)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_ip_ignored(ip: str, ignore_entries: set[str]) -> bool:
    if ip in ignore_entries:
        return True
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    for entry in ignore_entries:
        if "/" not in entry:
            continue
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


@dataclass
class PollResult:
    """Summary of a single discovery poll."""

    polled_at: str
    candidates_seen: int = 0
    unknown_found: int = 0
    notifications_sent: int = 0
    reconciled: int = 0
    error: str | None = None
    new_ips: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DevicePoller:
    """Periodically checks AdGuard Home for unassigned client IPs."""

    def __init__(
        self,
        settings: Settings,
        adguard: AdGuardClient,
        db: GuardianDB,
        notifier: HomeAssistantNotifier,
        discovery: LanDiscoveryService | None = None,
    ) -> None:
        self.settings = settings
        self.adguard = adguard
        self.db = db
        self.notifier = notifier
        self.discovery = discovery
        self.last_poll_at: str | None = None
        self.last_error: str | None = None
        self.last_result: PollResult | None = None
        self.adguard_reachable: bool | None = None
        self._poll_lock = asyncio.Lock()

    async def poll_once(self, *, force_discovery: bool = False) -> PollResult:
        """Run one discovery + reconciliation cycle."""
        async with self._poll_lock:
            result = PollResult(polled_at=_utcnow_iso())
            cfg = self.db.get_all_runtime_config(self.settings)

            if not cfg.adguard_url:
                self.adguard_reachable = None
                self.last_error = None
                self.last_result = result
                return result

            # Keep client synced with latest DB config if not running standalone mock
            if self.adguard._external_client is None:
                self.adguard.reconfigure(
                    base_url=cfg.adguard_url,
                    username=cfg.adguard_username,
                    password=cfg.adguard_password,
                    auto_create_clients=cfg.auto_create_clients,
                    timezone=cfg.tz,
                )

            try:
                clients_payload = await self.adguard.get_clients()
                self.adguard_reachable = True
            except AdGuardError as exc:
                self.adguard_reachable = False
                self.last_poll_at = result.polled_at
                self.last_error = str(exc)
                result.error = str(exc)
                self.last_result = result
                logger.warning("Poll failed: %s", exc)
                return result

            persistent = clients_payload["clients"]
            auto_clients = clients_payload["auto_clients"]

            lan_hints: dict[str, dict[str, Any]] = {}
            if self.discovery is not None:
                try:
                    lan_hints = await self.discovery.discover(
                        self.db,
                        enable_lan_discovery=cfg.enable_lan_discovery,
                        enable_online_oui=cfg.enable_online_oui,
                        force_ssdp=force_discovery,
                    )
                except Exception as exc:
                    logger.debug("LAN discovery skipped due to error: %s", exc)

            # Persist LAN hints for already-assigned persistent client IPs too.
            for client in persistent:
                client_name = str(client.get("name") or "").strip()
                if not client_name:
                    continue
                for ident in client.get("ids") or []:
                    ip_str = str(ident).strip()
                    hint = lan_hints.get(ip_str)
                    if hint:
                        self.db.update_device_hints(
                            ip_str,
                            mac=hint.get("mac"),
                            vendor=hint.get("vendor"),
                            upnp_name=hint.get("upnp_name"),
                            is_randomized_mac=bool(hint.get("is_randomized_mac")),
                            assigned_group=client_name,
                        )

            # Reconcile pending/flagged devices that were assigned directly in AdGuard UI.
            for tracked in self.db.list_devices():
                if tracked["status"] in ("pending", "flagged"):
                    matched_group = is_ip_known(tracked["ip"], persistent)
                    if matched_group:
                        self.db.reconcile_assigned(tracked["ip"], matched_group)
                        result.reconciled += 1

            candidates: dict[str, dict[str, str | None]] = {}
            ignore_ips = cfg.ignore_ips

            for auto in auto_clients:
                ip = str(auto.get("ip") or "").strip()
                if not ip or not _is_valid_ip(ip) or _is_ip_ignored(ip, ignore_ips):
                    continue
                candidates[ip] = {
                    "hostname": str(auto.get("name") or "").strip() or None,
                    "source": str(auto.get("source") or "auto_clients").strip() or "auto_clients",
                }

            querylog_entries = await self.adguard.get_recent_querylog_entries(limit=100)
            for entry in querylog_entries:
                ip = str(entry.get("client") or "").strip()
                if not ip or not _is_valid_ip(ip) or _is_ip_ignored(ip, ignore_ips):
                    continue
                if ip not in candidates:
                    candidates[ip] = {"hostname": None, "source": "querylog"}

            result.candidates_seen = len(candidates)

            for ip, meta in candidates.items():
                matched_group = is_ip_known(ip, persistent)
                if matched_group is not None:
                    self.db.reconcile_assigned(ip, matched_group)
                    continue

                result.unknown_found += 1
                domains = await self.adguard.get_recent_domains(ip)
                hint = lan_hints.get(ip) or {}
                device = self.db.upsert_seen_device(
                    ip=ip,
                    hostname=meta.get("hostname"),
                    source=meta.get("source"),
                    sample_domains=domains,
                    mac=hint.get("mac"),
                    vendor=hint.get("vendor"),
                    upnp_name=hint.get("upnp_name"),
                    is_randomized_mac=bool(hint.get("is_randomized_mac")),
                )

                if device["status"] == "pending" and not device.get("notified_at"):
                    result.new_ips.append(ip)
                    sent = await self.notifier.notify_unknown_device(
                        ip=ip,
                        hostname=device.get("upnp_name") or device.get("hostname"),
                        domains=device.get("sample_domains") or domains,
                        vendor=device.get("vendor"),
                    )
                    if sent:
                        self.db.mark_notified(ip)
                        result.notifications_sent += 1

            self.last_poll_at = result.polled_at
            self.last_error = None
            self.last_result = result
            return result

    async def run_forever(self) -> None:
        """Loop polling until cancelled, respecting dynamic interval changes."""
        logger.info("Starting AdGuard Guardian poller")
        while True:
            await self.poll_once()
            interval = self.db.get_all_runtime_config(self.settings).poll_interval_seconds
            await asyncio.sleep(max(5, interval))

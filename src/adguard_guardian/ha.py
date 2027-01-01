"""Home Assistant actionable mobile notification sender."""

from __future__ import annotations

import logging
from typing import Any, Callable

import httpx

from adguard_guardian.config import Settings
from adguard_guardian.db import RuntimeConfig

logger = logging.getLogger(__name__)


class HomeAssistantNotifier:
    """Sends actionable notifications to Home Assistant mobile_app notify services."""

    def __init__(
        self,
        settings: Settings,
        *,
        config_provider: Callable[[], RuntimeConfig] | None = None,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._config_provider = config_provider
        self.timeout = timeout
        self._external_client = http_client

    def _effective(self) -> tuple[str, str, list[str], list[str], bool]:
        if self._config_provider is not None:
            cfg = self._config_provider()
            return (
                cfg.ha_url,
                cfg.ha_token,
                cfg.ha_notify_services,
                cfg.notify_action_groups,
                cfg.notify_include_flag,
            )
        return (
            self.settings.ha_url,
            self.settings.ha_token,
            self.settings.ha_notify_services,
            self.settings.notify_action_groups,
            self.settings.notify_include_flag,
        )

    @property
    def enabled(self) -> bool:
        ha_url, ha_token, services, _, _ = self._effective()
        return bool(ha_url.strip() and ha_token.strip() and services)

    def build_payload(
        self,
        ip: str,
        hostname: str | None,
        domains: list[str],
        *,
        vendor: str | None = None,
    ) -> dict[str, Any]:
        """Build the HA notify service payload with AG_* action identifiers."""
        _, _, _, action_groups, include_flag = self._effective()
        details = [part for part in (hostname, vendor) if part]
        label = f"{ip} ({' · '.join(details)})" if details else ip
        dns_summary = ", ".join(domains[:5]) if domains else "no queries yet"
        tag = f"adguard_guardian_{ip.replace('.', '_').replace(':', '_')}"

        actions: list[dict[str, str]] = []
        for slug in action_groups:
            actions.append(
                {
                    "action": f"AG_ASSIGN|{slug}|{ip}",
                    "title": f"Add to {self.settings.short_label(slug)}",
                }
            )
        if include_flag:
            actions.append(
                {
                    "action": f"AG_FLAG|{ip}",
                    "title": "Flag for Later",
                }
            )

        return {
            "title": "New device on network",
            "message": f"{label}\nDNS: {dns_summary}",
            "data": {
                "tag": tag,
                "group": "adguard-guardian",
                "actions": actions,
            },
        }

    async def notify_unknown_device(
        self,
        ip: str,
        hostname: str | None,
        domains: list[str],
        *,
        vendor: str | None = None,
    ) -> bool:
        """Send an actionable notification for an unknown device."""
        ha_url, ha_token, services, _, _ = self._effective()
        if not (ha_url.strip() and ha_token.strip() and services):
            logger.warning(
                "Home Assistant notifications not configured; skipping alert for %s",
                ip,
            )
            return False

        payload = self.build_payload(ip, hostname, domains, vendor=vendor)
        return await self._post_to_services(ha_url, ha_token, services, payload)

    async def send_test_notification(
        self,
        ha_url: str,
        ha_token: str,
        services: list[str],
    ) -> dict[str, Any]:
        """Send a test notification to verify Home Assistant connectivity."""
        target = ha_url.strip().rstrip("/")
        if not target or not ha_token.strip() or not services:
            return {"ok": False, "detail": "HA URL, token, and at least one notify service are required."}

        payload = {
            "title": "AdGuard Guardian",
            "message": "Test notification — Home Assistant integration is working!",
            "data": {"tag": "adguard_guardian_test"},
        }
        headers = {
            "Authorization": f"Bearer {ha_token.strip()}",
            "Content-Type": "application/json",
        }
        sent: list[str] = []
        errors: list[str] = []

        async def _run(client: httpx.AsyncClient) -> None:
            for service in services:
                domain, _, service_name = service.strip().partition(".")
                if not service_name:
                    domain, service_name = "notify", domain
                url = f"{target}/api/services/{domain}/{service_name}"
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code < 400:
                        sent.append(service.strip())
                    else:
                        errors.append(f"{service}: HTTP {resp.status_code}")
                except httpx.HTTPError as exc:
                    errors.append(f"{service}: {exc}")

        if self._external_client is not None:
            await _run(self._external_client)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                await _run(client)

        return {
            "ok": bool(sent) and not errors,
            "sent": sent,
            "errors": errors,
        }

    async def _post_to_services(
        self,
        ha_url: str,
        ha_token: str,
        services: list[str],
        payload: dict[str, Any],
    ) -> bool:
        base_url = ha_url.rstrip("/")
        headers = {
            "Authorization": f"Bearer {ha_token}",
            "Content-Type": "application/json",
        }
        sent_any = False

        async def _send_all(client: httpx.AsyncClient) -> None:
            nonlocal sent_any
            for service in services:
                domain, _, service_name = service.partition(".")
                if not service_name:
                    domain, service_name = "notify", domain
                url = f"{base_url}/api/services/{domain}/{service_name}"
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code < 400:
                        sent_any = True
                    else:
                        logger.warning(
                            "HA notify %s failed (%s): %s",
                            service,
                            resp.status_code,
                            resp.text,
                        )
                except httpx.HTTPError as exc:
                    logger.warning("HA notify %s request error: %s", service, exc)

        if self._external_client is not None:
            await _send_all(self._external_client)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                await _send_all(client)

        return sent_any

"""Home Assistant actionable mobile notification sender."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from adguard_guardian.config import Settings

logger = logging.getLogger(__name__)


class HomeAssistantNotifier:
    """Sends actionable notifications to Home Assistant mobile_app notify services."""

    def __init__(
        self,
        settings: Settings,
        *,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.timeout = timeout
        self._external_client = http_client

    @property
    def enabled(self) -> bool:
        return bool(
            self.settings.ha_url.strip()
            and self.settings.ha_token.strip()
            and self.settings.ha_notify_services
        )

    def build_payload(
        self,
        ip: str,
        hostname: str | None,
        domains: list[str],
    ) -> dict[str, Any]:
        """Build the HA notify service payload with AG_* action identifiers."""
        label = f"{ip} ({hostname})" if hostname else ip
        dns_summary = ", ".join(domains[:5]) if domains else "no queries yet"
        tag = f"adguard_guardian_{ip.replace('.', '_').replace(':', '_')}"

        actions: list[dict[str, str]] = []
        for slug in self.settings.notify_action_groups:
            actions.append(
                {
                    "action": f"AG_ASSIGN|{slug}|{ip}",
                    "title": f"Add to {self.settings.short_label(slug)}",
                }
            )
        if self.settings.notify_include_flag:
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
    ) -> bool:
        """Send an actionable notification for an unknown device.

        Returns True if at least one notify service call succeeded.
        """
        if not self.enabled:
            logger.warning(
                "Home Assistant notifications not configured; skipping alert for %s",
                ip,
            )
            return False

        payload = self.build_payload(ip, hostname, domains)
        base_url = self.settings.ha_url.rstrip("/")
        headers = {
            "Authorization": f"Bearer {self.settings.ha_token}",
            "Content-Type": "application/json",
        }

        sent_any = False

        async def _send_all(client: httpx.AsyncClient) -> None:
            nonlocal sent_any
            for service in self.settings.ha_notify_services:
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

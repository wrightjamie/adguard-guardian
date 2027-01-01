"""Tests for DevicePoller discovery, DNS clues, deduplication, and reconciliation."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from adguard_guardian.adguard import AdGuardClient
from adguard_guardian.config import Settings
from adguard_guardian.db import GuardianDB
from adguard_guardian.ha import HomeAssistantNotifier
from adguard_guardian.poller import DevicePoller

AG_BASE = "http://adguard.test:9080"
HA_BASE = "http://ha.test:8123"


@respx.mock
async def test_poller_notifies_once_skips_ignored_and_reconciles(tmp_path: Path) -> None:
    settings = Settings(
        ADGUARD_URL=AG_BASE,
        HA_URL=HA_BASE,
        HA_TOKEN="ha-secret",
        HA_NOTIFY_SERVICES="notify.mobile_app_phone",
        IGNORE_IPS="127.0.0.1,192.168.1.1",
        NOTIFY_ACTION_GROUPS="son,daughter,trusted",
        NOTIFY_INCLUDE_FLAG=True,
        DATA_DIR=tmp_path,
    )
    db = GuardianDB(settings.db_path)
    adguard = AdGuardClient(AG_BASE)
    notifier = HomeAssistantNotifier(settings)
    poller = DevicePoller(settings, adguard, db, notifier)

    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Trusted Devices", "ids": ["192.168.1.10"]}],
                "auto_clients": [
                    {"ip": "127.0.0.1", "name": "localhost", "source": "etc/hosts"},
                    {"ip": "192.168.1.1", "name": "router", "source": "rDNS"},
                    {"ip": "192.168.1.10", "name": "nas", "source": "arp"},
                    {"ip": "192.168.1.55", "name": "mystery-phone", "source": "arp"},
                ],
            },
        )
    )
    respx.get(f"{AG_BASE}/control/querylog").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"client": "192.168.1.55", "question": {"name": "roblox.com."}},
                    {"client": "192.168.1.55", "question": {"name": "icloud.com."}},
                ]
            },
        )
    )
    ha_route = respx.post(f"{HA_BASE}/api/services/notify/mobile_app_phone").mock(
        return_value=httpx.Response(200, json=[])
    )

    first = await poller.poll_once()
    assert first.unknown_found == 1
    assert first.notifications_sent == 1
    assert first.new_ips == ["192.168.1.55"]
    assert ha_route.call_count == 1

    payload = json.loads(ha_route.calls[0].request.content)
    assert "192.168.1.55 (mystery-phone)" in payload["message"]
    assert "roblox.com, icloud.com" in payload["message"]
    actions = [a["action"] for a in payload["data"]["actions"]]
    assert actions == [
        "AG_ASSIGN|son|192.168.1.55",
        "AG_ASSIGN|daughter|192.168.1.55",
        "AG_ASSIGN|trusted|192.168.1.55",
        "AG_FLAG|192.168.1.55",
    ]

    # Second poll should NOT resend notification for the same device
    second = await poller.poll_once()
    assert second.unknown_found == 1
    assert second.notifications_sent == 0
    assert ha_route.call_count == 1

    # Manually assigned in AdGuard UI -> reconciled to assigned
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Son's Devices", "ids": ["192.168.1.55"]}],
                "auto_clients": [{"ip": "192.168.1.55", "name": "mystery-phone"}],
            },
        )
    )
    third = await poller.poll_once()
    assert third.reconciled == 1
    dev = db.get_device("192.168.1.55")
    assert dev is not None
    assert dev["status"] == "assigned"
    assert dev["assigned_group"] == "Son's Devices"


@respx.mock
async def test_poller_ignores_cidr_ranges(tmp_path: Path) -> None:
    settings = Settings(
        ADGUARD_URL=AG_BASE,
        IGNORE_IPS="127.0.0.1,172.16.0.0/12",
        DATA_DIR=tmp_path,
    )
    db = GuardianDB(settings.db_path)
    adguard = AdGuardClient(AG_BASE)
    notifier = HomeAssistantNotifier(settings)
    poller = DevicePoller(settings, adguard, db, notifier)

    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [],
                "auto_clients": [
                    {"ip": "172.18.0.2", "name": "docker-bridge", "source": "arp"},
                    {"ip": "192.168.0.77", "name": "phone", "source": "arp"},
                ],
            },
        )
    )
    respx.get(f"{AG_BASE}/control/querylog").mock(
        return_value=httpx.Response(200, json={"data": []})
    )

    res = await poller.poll_once()
    assert res.candidates_seen == 1
    assert db.get_device("172.18.0.2") is None
    assert db.get_device("192.168.0.77") is not None

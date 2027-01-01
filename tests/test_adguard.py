"""Tests for AdGuardClient read-modify-write safety and CIDR matching."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from adguard_guardian.adguard import (
    AdGuardClient,
    AdGuardError,
    ClientNotFoundError,
    is_ip_known,
)

BASE = "http://adguard.test:9080"


def test_is_ip_known_exact_and_cidr() -> None:
    clients = [
        {"name": "Son's Devices", "ids": ["192.168.1.20", "10.0.0.0/24"]},
        {"name": "Trusted Devices", "ids": ["192.168.1.50"]},
    ]
    assert is_ip_known("192.168.1.20", clients) == "Son's Devices"
    assert is_ip_known("10.0.0.42", clients) == "Son's Devices"
    assert is_ip_known("192.168.1.50", clients) == "Trusted Devices"
    assert is_ip_known("192.168.1.99", clients) is None
    assert is_ip_known("not-an-ip", clients) is None


@respx.mock
async def test_assign_ip_preserves_existing_fields_and_deduplicates() -> None:
    initial_client = {
        "name": "Son's Devices",
        "ids": ["192.168.1.20"],
        "use_global_settings": False,
        "filtering_enabled": True,
        "parental_enabled": True,
        "safesearch_enabled": True,
        "use_global_blocked_services": False,
        "blocked_services": ["youtube", "tiktok"],
        "blocked_services_schedule": {"time_zone": "Europe/Dublin"},
        "upstreams": ["https://dns.quad9.net/dns-query"],
        "tags": ["user_child"],
    }
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [initial_client], "auto_clients": []})
    )
    update_route = respx.post(f"{BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    client = AdGuardClient(BASE, "admin", "secret")
    result = await client.assign_ip("192.168.1.21", "Son's Devices")

    assert result["created"] is False
    assert update_route.call_count == 1
    sent = json.loads(update_route.calls[0].request.content)
    assert sent["name"] == "Son's Devices"
    assert sent["data"]["ids"] == ["192.168.1.20", "192.168.1.21"]
    assert sent["data"]["blocked_services"] == ["youtube", "tiktok"]
    assert sent["data"]["tags"] == ["user_child"]
    assert sent["data"]["upstreams"] == ["https://dns.quad9.net/dns-query"]
    assert sent["data"]["parental_enabled"] is True

    # Re-assigning the same IP is a no-op
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [sent["data"]], "auto_clients": []})
    )
    await client.assign_ip("192.168.1.21", "Son's Devices")
    assert update_route.call_count == 1


@respx.mock
async def test_assign_ip_auto_create_and_not_found() -> None:
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [], "auto_clients": []})
    )
    add_route = respx.post(f"{BASE}/control/clients/add").mock(
        return_value=httpx.Response(200, text="OK")
    )

    client_create = AdGuardClient(BASE, auto_create_clients=True, timezone="Europe/Dublin")
    res = await client_create.assign_ip("192.168.1.33", "Trusted Devices")
    assert res["created"] is True
    assert add_route.call_count == 1
    added = json.loads(add_route.calls[0].request.content)
    assert added["name"] == "Trusted Devices"
    assert added["ids"] == ["192.168.1.33"]
    assert added["use_global_blocked_services"] is False
    assert added["blocked_services_schedule"] == {"time_zone": "Europe/Dublin"}

    client_no_create = AdGuardClient(BASE, auto_create_clients=False)
    with pytest.raises(ClientNotFoundError):
        await client_no_create.assign_ip("192.168.1.33", "Missing Group")


@respx.mock
async def test_assign_ip_moves_from_other_group_before_adding_or_updating() -> None:
    call_log: list[tuple[str, dict]] = []

    def _record_update(request: httpx.Request) -> httpx.Response:
        call_log.append(("update", json.loads(request.content)))
        return httpx.Response(200, text="OK")

    def _record_add(request: httpx.Request) -> httpx.Response:
        call_log.append(("add", json.loads(request.content)))
        return httpx.Response(200, text="OK")

    def _record_delete(request: httpx.Request) -> httpx.Response:
        call_log.append(("delete", json.loads(request.content)))
        return httpx.Response(200, text="OK")

    clients = [
        {
            "name": "Son's Devices",
            "ids": ["192.168.1.20", "192.168.1.25"],
            "use_global_blocked_services": False,
            "blocked_services": ["youtube"],
        },
        {
            "name": "Daughter's Devices",
            "ids": ["192.168.1.30"],
            "use_global_blocked_services": False,
            "blocked_services": [],
        },
        {
            "name": "Trusted Devices",
            "ids": ["192.168.1.40"],
            "use_global_blocked_services": False,
            "blocked_services": [],
        },
    ]
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": clients, "auto_clients": []})
    )
    respx.post(f"{BASE}/control/clients/update").mock(side_effect=_record_update)
    respx.post(f"{BASE}/control/clients/add").mock(side_effect=_record_add)
    respx.post(f"{BASE}/control/clients/delete").mock(side_effect=_record_delete)

    client = AdGuardClient(BASE)

    # 1. Move from multi-IP group into existing target: source update MUST happen before target update
    res_moved = await client.assign_ip("192.168.1.25", "Trusted Devices")
    assert res_moved["removed_from"] == ["Son's Devices"]
    assert res_moved["deleted_clients"] == []
    assert [c[0] for c in call_log] == ["update", "update"]
    assert call_log[0][1]["name"] == "Son's Devices"
    assert call_log[0][1]["data"]["ids"] == ["192.168.1.20"]
    assert call_log[1][1]["name"] == "Trusted Devices"
    assert call_log[1][1]["data"]["ids"] == ["192.168.1.40", "192.168.1.25"]

    # 2. Move into a brand-new (auto-created) group: source update MUST happen before /add
    call_log.clear()
    res_new = await client.assign_ip("192.168.1.25", "IoT Devices")
    assert res_new["created"] is True
    assert res_new["removed_from"] == ["Son's Devices"]
    assert [c[0] for c in call_log] == ["update", "add"]
    assert call_log[0][1]["name"] == "Son's Devices"
    assert call_log[1][1]["name"] == "IoT Devices"
    assert call_log[1][1]["ids"] == ["192.168.1.25"]

    # 3. Move the last IP from a single-IP group: /delete MUST happen before target update
    call_log.clear()
    res_last = await client.assign_ip("192.168.1.30", "Trusted Devices")
    assert res_last["removed_from"] == ["Daughter's Devices"]
    assert res_last["deleted_clients"] == ["Daughter's Devices"]
    assert res_last["warnings"] == []
    assert [c[0] for c in call_log] == ["delete", "update"]
    assert call_log[0][1] == {"name": "Daughter's Devices"}
    assert call_log[1][1]["name"] == "Trusted Devices"
    assert call_log[1][1]["data"]["ids"] == ["192.168.1.40", "192.168.1.30"]


@respx.mock
async def test_assign_ip_rolls_back_source_if_target_fails() -> None:
    clients = [
        {
            "name": "Son's Devices",
            "ids": ["192.168.1.20"],
            "use_global_blocked_services": False,
            "blocked_services": ["youtube"],
        }
    ]
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": clients, "auto_clients": []})
    )
    delete_route = respx.post(f"{BASE}/control/clients/delete").mock(
        return_value=httpx.Response(200, text="OK")
    )
    add_route = respx.post(f"{BASE}/control/clients/add").mock(
        side_effect=[
            httpx.Response(500, text="AdGuard internal error"),
            httpx.Response(200, text="OK"),
        ]
    )

    client = AdGuardClient(BASE, timezone="Europe/Dublin")
    with pytest.raises(AdGuardError):
        await client.assign_ip("192.168.1.20", "Trusted Devices")

    assert delete_route.call_count == 1
    assert add_route.call_count == 2
    restored = json.loads(add_route.calls[1].request.content)
    assert restored["name"] == "Son's Devices"
    assert restored["ids"] == ["192.168.1.20"]
    assert restored["blocked_services"] == ["youtube"]


@respx.mock
async def test_update_blocked_services_preserves_live_ips() -> None:
    existing = {
        "name": "Son's Devices",
        "ids": ["192.168.1.20", "192.168.1.77"],
        "use_global_settings": True,
        "use_global_blocked_services": True,
        "blocked_services": [],
        "tags": ["user_child"],
    }
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [existing], "auto_clients": []})
    )
    update_route = respx.post(f"{BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    client = AdGuardClient(BASE, timezone="Europe/Dublin")
    updated = await client.update_blocked_services("Son's Devices", ["tiktok", "youtube", "youtube"])
    assert updated["ids"] == ["192.168.1.20", "192.168.1.77"]
    assert updated["blocked_services"] == ["tiktok", "youtube"]
    assert updated["use_global_blocked_services"] is False
    assert updated["tags"] == ["user_child"]
    assert updated["blocked_services_schedule"] == {"time_zone": "Europe/Dublin"}
    assert update_route.call_count == 1


@respx.mock
async def test_remove_ip_deletes_client_when_last_identifier() -> None:
    existing = {"name": "Son's Devices", "ids": ["192.168.1.20"]}
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [existing], "auto_clients": []})
    )
    delete_route = respx.post(f"{BASE}/control/clients/delete").mock(
        return_value=httpx.Response(200, text="OK")
    )

    client = AdGuardClient(BASE)
    res = await client.remove_ip("192.168.1.20", "Son's Devices")
    assert res["ids"] == []
    assert res["deleted_client"] is True
    assert delete_route.call_count == 1
    assert json.loads(delete_route.calls[0].request.content) == {"name": "Son's Devices"}


@respx.mock
async def test_remove_ip_from_all_groups_handles_multi_single_and_cidr() -> None:
    clients = [
        {"name": "Son's Devices", "ids": ["192.168.1.20", "192.168.1.21"]},
        {"name": "Daughter's Devices", "ids": ["192.168.1.20"]},
        {"name": "Subnet Group", "ids": ["192.168.1.0/24"]},
    ]
    respx.get(f"{BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": clients, "auto_clients": []})
    )
    update_route = respx.post(f"{BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )
    delete_route = respx.post(f"{BASE}/control/clients/delete").mock(
        return_value=httpx.Response(200, text="OK")
    )

    client = AdGuardClient(BASE)
    res = await client.remove_ip_from_all_groups("192.168.1.20")
    assert res["removed_from"] == ["Son's Devices", "Daughter's Devices"]
    assert res["deleted_clients"] == ["Daughter's Devices"]
    assert update_route.call_count == 1
    assert json.loads(update_route.calls[0].request.content)["data"]["ids"] == ["192.168.1.21"]
    assert delete_route.call_count == 1
    assert json.loads(delete_route.calls[0].request.content) == {"name": "Daughter's Devices"}


@respx.mock
async def test_get_recent_domains_filters_exact_ip() -> None:
    respx.get(f"{BASE}/control/querylog").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"client": "192.168.1.200", "question": {"name": "wrong.example."}},
                    {"client": "192.168.1.20", "question": {"name": "roblox.com."}},
                    {"client": "192.168.1.20", "question": {"name": "roblox.com."}},
                    {"client": "192.168.1.20", "question": {"name": "icloud.com."}},
                ]
            },
        )
    )
    client = AdGuardClient(BASE)
    domains = await client.get_recent_domains("192.168.1.20")
    assert domains == ["roblox.com", "icloud.com"]

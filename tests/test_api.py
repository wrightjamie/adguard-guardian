"""Integration tests for FastAPI routes, auth, and static UI serving."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from adguard_guardian.app import create_app
from adguard_guardian.config import Settings

AG_BASE = "http://adguard.test:9080"
TOKEN = "super-secret-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _make_settings(tmp_path: Path, token: str = TOKEN) -> Settings:
    return Settings(
        ADGUARD_URL=AG_BASE,
        ADGUARD_USERNAME="admin",
        ADGUARD_PASSWORD="pw",
        GUARDIAN_API_TOKEN=token,
        DATA_DIR=tmp_path,
    )


async def test_health_and_ui_routes(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        index = await client.get("/")
        assert index.status_code == 200
        assert "text/html" in index.headers["content-type"]
        assert "AdGuard Guardian" in index.text
        assert "/static/favicon.svg" in index.text
        assert "/static/icon-192.png" in index.text

        for icon_path in (
            "/favicon.ico",
            "/apple-touch-icon.png",
            "/static/favicon.svg",
            "/static/favicon-32x32.png",
            "/static/icon-192.png",
            "/static/site.webmanifest",
        ):
            res = await client.get(icon_path)
            assert res.status_code == 200, f"Expected 200 for {icon_path}"


async def test_auth_rejects_missing_and_invalid_token(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/api/v1/status")).status_code == 401
        assert (
            await client.get("/api/v1/status", headers={"Authorization": "Bearer wrong"})
        ).status_code == 401
        ok = await client.get("/api/v1/status", headers=AUTH)
        assert ok.status_code == 200
        assert "counts" in ok.json() and "groups" in ok.json()


@respx.mock
async def test_classify_action_id_and_structured_payloads(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [
                    {
                        "name": "Son's Devices",
                        "ids": ["192.168.1.20"],
                        "use_global_blocked_services": False,
                        "blocked_services": ["youtube"],
                    }
                ],
                "auto_clients": [],
            },
        )
    )
    update_route = respx.post(f"{AG_BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    app = create_app(_make_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Assign via action_id (from HA notification tap)
        r1 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"action_id": "AG_ASSIGN|son|192.168.1.44"},
        )
        assert r1.status_code == 200
        assert r1.json()["group"] == "Son's Devices"
        sent = json.loads(update_route.calls[0].request.content)
        assert sent["data"]["ids"] == ["192.168.1.20", "192.168.1.44"]
        assert sent["data"]["blocked_services"] == ["youtube"]

        # 2. Flag via action_id
        r2 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"action_id": "AG_FLAG|192.168.1.45"},
        )
        assert r2.status_code == 200
        assert r2.json()["device"]["status"] == "flagged"

        # 3. Ignore via action_id
        r3 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"action_id": "AG_IGNORE|192.168.1.46"},
        )
        assert r3.status_code == 200
        assert r3.json()["device"]["status"] == "ignored"

        # 4. Assign via structured JSON
        r4 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"ip": "192.168.1.47", "action": "assign", "group": "son"},
        )
        assert r4.status_code == 200
        assert r4.json()["device"]["assigned_group"] == "Son's Devices"

        # 5. Malformed action_id returns 400
        r5 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"action_id": "BAD_FORMAT"},
        )
        assert r5.status_code == 400


@respx.mock
async def test_services_endpoint_accepts_list_csv_and_json_string(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [
                    {
                        "name": "Son's Devices",
                        "ids": ["192.168.1.20", "192.168.1.21"],
                        "use_global_blocked_services": True,
                        "blocked_services": [],
                    }
                ],
                "auto_clients": [],
            },
        )
    )
    respx.post(f"{AG_BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    app = create_app(_make_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for body in (
            {"services": ["youtube", "tiktok"]},
            {"services": "youtube,tiktok"},
            {"services": '["youtube", "tiktok"]'},
        ):
            resp = await client.post(
                "/api/v1/groups/son/services",
                headers=AUTH,
                json=body,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["blocked_services"] == ["tiktok", "youtube"]
            assert data["ids"] == ["192.168.1.20", "192.168.1.21"]


@respx.mock
async def test_remove_ip_endpoint_deletes_last_ip_and_resets_device_status(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Son's Devices", "ids": ["192.168.1.20"]}],
                "auto_clients": [],
            },
        )
    )
    delete_route = respx.post(f"{AG_BASE}/control/clients/delete").mock(
        return_value=httpx.Response(200, text="OK")
    )

    app = create_app(_make_settings(tmp_path), start_poller=False)
    app.state.db.set_status("192.168.1.20", "assigned", assigned_group="Son's Devices")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.delete("/api/v1/groups/son/ips/192.168.1.20", headers=AUTH)
        assert resp.status_code == 200
        body = resp.json()
        assert body["deleted_client"] is True
        assert body["ids"] == []
        assert delete_route.call_count == 1

    dev = app.state.db.get_device("192.168.1.20")
    assert dev is not None
    assert dev["status"] == "pending"
    assert dev["assigned_group"] is None


@respx.mock
async def test_flag_and_ignore_remove_ip_from_adguard(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Son's Devices", "ids": ["192.168.1.20", "192.168.1.21"]}],
                "auto_clients": [],
            },
        )
    )
    update_route = respx.post(f"{AG_BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    app = create_app(_make_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_flag = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"ip": "192.168.1.20", "action": "flag"},
        )
        assert r_flag.status_code == 200
        assert r_flag.json()["removed_from"] == ["Son's Devices"]
        assert r_flag.json()["device"]["status"] == "flagged"
        assert update_route.call_count == 1

        r_ignore = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"ip": "192.168.1.21", "action": "ignore"},
        )
        assert r_ignore.status_code == 200
        assert r_ignore.json()["removed_from"] == ["Son's Devices"]
        assert r_ignore.json()["device"]["status"] == "ignored"
        assert update_route.call_count == 2


def test_default_groups_include_iot_and_self_hosted() -> None:
    cfg = Settings()
    assert cfg.groups["iot"] == "IoT Devices"
    assert cfg.groups["self-hosted"] == "Self-Hosted"
    assert cfg.notify_action_groups == ["son", "daughter", "trusted"]


@respx.mock
async def test_groups_endpoint_includes_ip_hostnames(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Self-Hosted", "ids": ["192.168.1.10", "192.168.1.11"]}],
                "auto_clients": [{"ip": "192.168.1.10", "name": "homelab-nas"}],
            },
        )
    )
    app = create_app(_make_settings(tmp_path), start_poller=False)
    app.state.db.upsert_seen_device("192.168.1.11", hostname="homeassistant")
    app.state.db.upsert_seen_device("192.168.1.10", hostname="stale-db-name")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/groups", headers=AUTH)
        assert resp.status_code == 200
        hostnames = resp.json()["ip_hostnames"]
        assert hostnames["192.168.1.10"] == "homelab-nas"
        assert hostnames["192.168.1.11"] == "homeassistant"


@respx.mock
async def test_device_naming_endpoints_and_group_details(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Smart TVs", "ids": ["192.168.1.30"]}],
                "auto_clients": [{"ip": "192.168.1.30", "name": "auto-tv-name"}],
            },
        )
    )
    respx.post(f"{AG_BASE}/control/clients/update").mock(
        return_value=httpx.Response(200, text="OK")
    )

    app = create_app(_make_settings(tmp_path), start_poller=False)
    app.state.db.upsert_seen_device(
        "192.168.1.31",
        mac="28:E6:A9:2C:F2:8C",
        vendor="Samsung",
        upnp_name="Living Room TV",
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Name an existing group IP
        r1 = await client.put(
            "/api/v1/devices/192.168.1.30",
            headers=AUTH,
            json={"display_name": "Kitchen TV", "assigned_group": "tvs"},
        )
        assert r1.status_code == 200
        assert r1.json()["device"]["display_name"] == "Kitchen TV"
        assert r1.json()["device"]["status"] == "assigned"
        assert r1.json()["device"]["assigned_group"] == "Smart TVs"

        # Classify + name in one call
        r2 = await client.post(
            "/api/v1/actions/classify",
            headers=AUTH,
            json={"ip": "192.168.1.31", "action": "assign", "group": "tvs", "display_name": "Lounge TV"},
        )
        assert r2.status_code == 200
        assert r2.json()["device"]["display_name"] == "Lounge TV"

        # Groups endpoint prioritizes display_name over auto_clients name
        g_resp = await client.get("/api/v1/groups", headers=AUTH)
        assert g_resp.status_code == 200
        g_data = g_resp.json()
        assert g_data["ip_hostnames"]["192.168.1.30"] == "Kitchen TV"
        assert g_data["ip_details"]["192.168.1.31"]["vendor"] == "Samsung"
        assert g_data["ip_details"]["192.168.1.31"]["upnp_name"] == "Living Room TV"

        # Clear device name
        r3 = await client.put(
            "/api/v1/devices/192.168.1.30",
            headers=AUTH,
            json={"display_name": ""},
        )
        assert r3.status_code == 200
        assert r3.json()["device"]["display_name"] is None


@respx.mock
async def test_group_icons_in_groups_endpoint(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [], "auto_clients": []})
    )
    app = create_app(_make_settings(tmp_path), start_poller=False)
    app.state.db.update_group("son", icon="🎮")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/groups", headers=AUTH)
        assert resp.status_code == 200
        by_slug = {g["slug"]: g for g in resp.json()["groups"] if g["slug"]}
        assert by_slug["son"]["icon"] == "🎮"
        assert by_slug["daughter"]["icon"] == "👧"
        assert by_slug["iot"]["icon"] == "💡"


@respx.mock
async def test_group_ip_ranges_and_proposed_device_category(tmp_path: Path) -> None:
    from adguard_guardian.security import hash_password

    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(200, json={"clients": [], "auto_clients": []})
    )
    app = create_app(_make_settings(tmp_path), start_poller=False)
    app.state.db.set_admin("admin", hash_password("secret-pw-123"))
    app.state.db.upsert_seen_device("192.168.0.44", hostname="sons-ipad")
    app.state.db.upsert_seen_device("192.168.0.210", hostname="unknown-phone")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "secret-pw-123"},
        )
        assert login.status_code == 200

        # Invalid range rejected with 400
        bad = await client.put(
            "/api/v1/groups/son",
            json={"ip_range": "192.168.0.60-40"},
        )
        assert bad.status_code == 400

        # Valid range saved
        ok = await client.put(
            "/api/v1/groups/son",
            json={"ip_range": "192.168.0.40-49"},
        )
        assert ok.status_code == 200
        assert ok.json()["group"]["ip_range"] == "192.168.0.40-49"

        # Devices endpoint enriches matching IPs with proposed_group
        devs = await client.get("/api/v1/devices", headers=AUTH)
        assert devs.status_code == 200
        by_ip = {d["ip"]: d for d in devs.json()["devices"]}
        assert by_ip["192.168.0.44"]["proposed_group"] == "Son's Devices"
        assert by_ip["192.168.0.44"]["proposed_group_slug"] == "son"
        assert by_ip["192.168.0.44"]["proposed_group_icon"] == "👦"
        assert by_ip["192.168.0.210"]["proposed_group"] is None


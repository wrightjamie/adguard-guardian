"""Tests for Setup Wizard, encryption at rest, dual auth, Settings, and editable Groups."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import respx

from adguard_guardian.app import create_app
from adguard_guardian.config import Settings

AG_BASE = "http://adguard.test:9080"
HA_BASE = "http://ha.test:8123"


def _make_empty_settings(tmp_path: Path) -> Settings:
    return Settings(
        ADGUARD_URL="",
        ADGUARD_USERNAME="",
        ADGUARD_PASSWORD="",
        HA_URL="",
        HA_TOKEN="",
        GUARDIAN_API_TOKEN="",
        DATA_DIR=tmp_path,
    )


@respx.mock
async def test_setup_wizard_encryption_dual_auth_and_groups_crud(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [
                    {
                        "name": "Kid One",
                        "ids": ["192.168.1.20"],
                        "use_global_blocked_services": False,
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
    respx.post(f"{HA_BASE}/api/services/notify/mobile_app_phone").mock(
        return_value=httpx.Response(200, json=[])
    )

    app = create_app(_make_empty_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Before setup
        st = await client.get("/api/v1/auth/status")
        assert st.status_code == 200
        assert st.json()["setup_complete"] is False
        assert st.json()["authenticated"] is False

        # Test AdGuard connection in wizard
        ag_test = await client.post(
            "/api/v1/setup/test-adguard",
            json={
                "adguard_url": AG_BASE,
                "adguard_username": "admin",
                "adguard_password": "ag-super-password",
            },
        )
        assert ag_test.status_code == 200
        assert ag_test.json()["ok"] is True
        assert ag_test.json()["existing_clients"] == ["Kid One"]

        # Test HA notification in wizard
        ha_test = await client.post(
            "/api/v1/setup/test-ha",
            json={
                "ha_url": HA_BASE,
                "ha_token": "ha-secret-token",
                "ha_notify_services": "notify.mobile_app_phone",
            },
        )
        assert ha_test.status_code == 200
        assert ha_test.json()["ok"] is True

        # 2. Complete setup -> sets HttpOnly session cookie and returns API key
        complete = await client.post(
            "/api/v1/setup/complete",
            json={
                "admin_username": "jamie",
                "admin_password": "CorrectHorseBattery1!",
                "adguard_url": AG_BASE,
                "adguard_username": "admin",
                "adguard_password": "ag-super-password",
                "ha_url": HA_BASE,
                "ha_token": "ha-secret-token",
                "ha_notify_services": "notify.mobile_app_phone",
                "groups": [
                    {"slug": "kid1", "name": "Kid One", "notify_action": True},
                    {"slug": "guests", "name": "Guest Devices", "notify_action": False},
                ],
            },
        )
        assert complete.status_code == 200
        body = complete.json()
        assert body["setup_complete"] is True
        api_key = body["api_key"]
        assert api_key.startswith("agg_")
        assert "guardian_session" in client.cookies

        # 3. Re-running setup is blocked (409)
        retry = await client.post(
            "/api/v1/setup/complete",
            json={
                "admin_username": "hacker",
                "admin_password": "AnotherPassword123!",
                "adguard_url": AG_BASE,
            },
        )
        assert retry.status_code == 409

        # 4. Verify secrets are encrypted at rest in SQLite
        conn = sqlite3.connect(str(tmp_path / "guardian.db"))
        rows = dict(conn.execute("SELECT key, value FROM app_config").fetchall())
        conn.close()
        assert rows["adguard_password"] != "ag-super-password"
        assert rows["ha_token"] != "ha-secret-token"
        assert rows["api_key"] != api_key
        assert "CorrectHorseBattery1!" not in rows["admin_password_hash"]

        # 5. Admin session can manage editable groups CRUD
        created = await client.post(
            "/api/v1/groups",
            json={"slug": "work", "name": "Work Laptop", "notify_action": True},
        )
        assert created.status_code == 201
        updated = await client.put(
            "/api/v1/groups/work",
            json={"name": "Work Devices", "notify_action": False},
        )
        assert updated.status_code == 200
        assert updated.json()["group"]["name"] == "Work Devices"
        deleted = await client.delete("/api/v1/groups/work")
        assert deleted.status_code == 200

        # 6. Dual auth separation: logout, verify Bearer API key allowed on machine routes
        #    but rejected with 403 on admin-only routes
        await client.post("/api/v1/auth/logout")
        assert (await client.get("/api/v1/settings")).status_code == 401

        ha_headers = {"Authorization": f"Bearer {api_key}"}
        classify = await client.post(
            "/api/v1/actions/classify",
            headers=ha_headers,
            json={"action_id": "AG_ASSIGN|kid1|192.168.1.91"},
        )
        assert classify.status_code == 200
        assert classify.json()["group"] == "Kid One"

        svc = await client.post(
            "/api/v1/groups/kid1/services",
            headers=ha_headers,
            json={"services": "youtube,tiktok"},
        )
        assert svc.status_code == 200
        assert svc.json()["blocked_services"] == ["tiktok", "youtube"]

        assert (await client.get("/api/v1/settings", headers=ha_headers)).status_code == 403
        assert (
            await client.post(
                "/api/v1/settings/rotate-api-key",
                headers=ha_headers,
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/groups",
                headers=ha_headers,
                json={"slug": "evil", "name": "Evil"},
            )
        ).status_code == 403

        # 7. Admin login, wrong password rejection, password change, and API key rotation
        bad_login = await client.post(
            "/api/v1/auth/login",
            json={"username": "jamie", "password": "wrong-password"},
        )
        assert bad_login.status_code == 401

        good_login = await client.post(
            "/api/v1/auth/login",
            json={"username": "jamie", "password": "CorrectHorseBattery1!"},
        )
        assert good_login.status_code == 200

        pw_change = await client.post(
            "/api/v1/auth/password",
            json={
                "current_password": "CorrectHorseBattery1!",
                "new_password": "NewStrongPassword2!",
            },
        )
        assert pw_change.status_code == 200

        rotated = await client.post("/api/v1/settings/rotate-api-key")
        assert rotated.status_code == 200
        new_api_key = rotated.json()["api_key"]
        assert new_api_key != api_key

        # Old API key is immediately invalidated; new API key works
        await client.post("/api/v1/auth/logout")
        assert (await client.get("/api/v1/status", headers=ha_headers)).status_code == 401
        assert (
            await client.get(
                "/api/v1/status",
                headers={"Authorization": f"Bearer {new_api_key}"},
            )
        ).status_code == 200

        # New password logs in
        relogin = await client.post(
            "/api/v1/auth/login",
            json={"username": "jamie", "password": "NewStrongPassword2!"},
        )
        assert relogin.status_code == 200


@respx.mock
async def test_poller_uses_dynamic_db_groups_for_notifications(tmp_path: Path) -> None:
    respx.get(f"{AG_BASE}/control/clients").mock(
        return_value=httpx.Response(
            200,
            json={
                "clients": [{"name": "Kid One", "ids": ["192.168.1.20"]}],
                "auto_clients": [{"ip": "192.168.1.77", "name": "new-tablet"}],
            },
        )
    )
    respx.get(f"{AG_BASE}/control/querylog").mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"client": "192.168.1.77", "question": {"name": "roblox.com."}}]},
        )
    )
    ha_route = respx.post(f"{HA_BASE}/api/services/notify/mobile_app_phone").mock(
        return_value=httpx.Response(200, json=[])
    )

    app = create_app(_make_empty_settings(tmp_path), start_poller=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post(
            "/api/v1/setup/complete",
            json={
                "admin_username": "admin",
                "admin_password": "Password123!",
                "adguard_url": AG_BASE,
                "ha_url": HA_BASE,
                "ha_token": "tok",
                "ha_notify_services": "notify.mobile_app_phone",
                "groups": [
                    {"slug": "kid1", "name": "Kid One", "notify_action": True},
                    {"slug": "guests", "name": "Guests", "notify_action": False},
                ],
            },
        )
        poll = await client.post("/api/v1/poll")
        assert poll.status_code == 200
        assert poll.json()["notifications_sent"] == 1
        sent_payload = json.loads(ha_route.calls[0].request.content)
        actions = [a["action"] for a in sent_payload["data"]["actions"]]
        # Only notify_action=True group + Flag appears
        assert actions == ["AG_ASSIGN|kid1|192.168.1.77", "AG_FLAG|192.168.1.77"]

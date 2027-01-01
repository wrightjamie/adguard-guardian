"""FastAPI application factory and API v1 routes for AdGuard Guardian."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import secrets
import sqlite3
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from adguard_guardian import __version__
from adguard_guardian.adguard import (
    AdGuardClient,
    AdGuardError,
    ClientNotFoundError,
    LastIdentifierError,
)
from adguard_guardian.config import Settings
from adguard_guardian.db import (
    VALID_STATUSES,
    GuardianDB,
    default_icon_for_group,
    propose_group_for_ip,
)
from adguard_guardian.discovery import LanDiscoveryService
from adguard_guardian.ha import HomeAssistantNotifier
from adguard_guardian.poller import DevicePoller
from adguard_guardian.security import (
    SecretBox,
    generate_api_key,
    hash_password,
    verify_password,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE_NAME = "guardian_session"
SESSION_TTL_SECONDS = 7 * 86400


class ClassifyRequest(BaseModel):
    """Accepts either HA notification action_id or structured fields."""

    action_id: str | None = None
    ip: str | None = None
    action: Literal["assign", "flag", "ignore"] | None = None
    group: str | None = None
    display_name: str | None = Field(default=None, max_length=80)


class DeviceNameRequest(BaseModel):
    """Set or clear a friendly display name for a device IP."""

    display_name: str = Field(default="", max_length=80)
    assigned_group: str | None = None


class ServicesUpdateRequest(BaseModel):
    """Accepts a list of service IDs, a comma-separated string, or JSON array string."""

    services: list[str]

    @field_validator("services", mode="before")
    @classmethod
    def _coerce_services(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, list):
                        return [str(item).strip() for item in parsed if str(item).strip()]
                except json.JSONDecodeError:
                    pass
            return [part.strip() for part in stripped.split(",") if part.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("services must be a list of strings or a comma-separated string")


class LoginRequest(BaseModel):
    username: str
    password: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


class GroupInput(BaseModel):
    slug: str
    name: str
    notify_action: bool = False
    icon: str = Field(default="", max_length=16)
    ip_range: str = Field(default="", max_length=255)


class GroupUpdateInput(BaseModel):
    name: str | None = None
    notify_action: bool | None = None
    sort_order: int | None = None
    icon: str | None = Field(default=None, max_length=16)
    ip_range: str | None = Field(default=None, max_length=255)


class TestAdGuardRequest(BaseModel):
    adguard_url: str | None = None
    adguard_username: str | None = None
    adguard_password: str | None = None


class TestHARequest(BaseModel):
    ha_url: str | None = None
    ha_token: str | None = None
    ha_notify_services: str | None = None


class SetupCompleteRequest(BaseModel):
    admin_username: str = Field(min_length=1)
    admin_password: str = Field(min_length=8)
    adguard_url: str = Field(min_length=1)
    adguard_username: str = ""
    adguard_password: str = ""
    ha_url: str = ""
    ha_token: str = ""
    ha_notify_services: str = ""
    poll_interval_seconds: int = Field(default=60, ge=5)
    auto_create_clients: bool = True
    ignore_ips: str = "127.0.0.1,::1"
    notify_include_flag: bool = True
    groups: list[GroupInput] = Field(default_factory=list)


class SettingsUpdateRequest(BaseModel):
    adguard_url: str | None = None
    adguard_username: str | None = None
    adguard_password: str | None = None
    ha_url: str | None = None
    ha_token: str | None = None
    ha_notify_services: str | None = None
    poll_interval_seconds: int | None = Field(default=None, ge=5)
    auto_create_clients: bool | None = None
    ignore_ips: str | None = None
    notify_include_flag: bool | None = None
    enable_lan_discovery: bool | None = None
    enable_online_oui: bool | None = None


def _validate_ip(raw_ip: str) -> str:
    cleaned = raw_ip.strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid IP address: {raw_ip!r}",
        ) from exc


def _parse_action_id(action_id: str) -> tuple[str, str, str | None]:
    """Parse ``AG_ASSIGN|<slug>|<ip>``, ``AG_FLAG|<ip>``, or ``AG_IGNORE|<ip>``."""
    parts = action_id.strip().split("|")
    prefix = parts[0].upper() if parts else ""
    if prefix == "AG_ASSIGN" and len(parts) == 3:
        return "assign", parts[2], parts[1]
    if prefix == "AG_FLAG" and len(parts) == 2:
        return "flag", parts[1], None
    if prefix == "AG_IGNORE" and len(parts) == 2:
        return "ignore", parts[1], None
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"Malformed action_id: {action_id!r}",
    )


def _is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )


def _mask_key(api_key: str) -> str:
    if not api_key:
        return ""
    if len(api_key) <= 10:
        return "••••••"
    return f"{api_key[:6]}…{api_key[-4:]}"


def _parse_services_csv(raw: str) -> list[str]:
    return [s.strip() for s in raw.split(",") if s.strip()]


def create_app(
    settings: Settings | None = None,
    *,
    start_poller: bool = True,
    adguard_client: AdGuardClient | None = None,
    notifier: HomeAssistantNotifier | None = None,
    discovery: LanDiscoveryService | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or Settings()
    secret_box = SecretBox(cfg.data_dir, cfg.guardian_master_key)
    db = GuardianDB(cfg.db_path, secret_box=secret_box)
    db.seed_default_groups_if_empty(cfg)

    runtime_init = db.get_all_runtime_config(cfg)
    adguard = adguard_client or AdGuardClient(
        base_url=runtime_init.adguard_url,
        username=runtime_init.adguard_username,
        password=runtime_init.adguard_password,
        auto_create_clients=runtime_init.auto_create_clients,
        timezone=runtime_init.tz,
    )
    ha_notifier = notifier or HomeAssistantNotifier(
        cfg,
        config_provider=lambda: db.get_all_runtime_config(cfg),
    )
    lan_discovery = discovery or LanDiscoveryService()
    poller = DevicePoller(cfg, adguard, db, ha_notifier, discovery=lan_discovery)

    def _sync_adguard_client() -> None:
        if adguard._external_client is not None:
            return
        rt = db.get_all_runtime_config(cfg)
        adguard.reconfigure(
            base_url=rt.adguard_url,
            username=rt.adguard_username,
            password=rt.adguard_password,
            auto_create_clients=rt.auto_create_clients,
            timezone=rt.tz,
        )

    def _get_session_user(request: Request) -> str | None:
        cookie = request.cookies.get(SESSION_COOKIE_NAME)
        return secret_box.verify_session(cookie)

    def _bearer_matches(authorization: str | None) -> bool:
        if not authorization:
            return False
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer":
            return False
        candidate = token.strip()
        if not candidate:
            return False
        expected = db.get_all_runtime_config(cfg).api_key.strip()
        if not expected:
            return False
        return secrets.compare_digest(candidate, expected)

    def require_auth(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Accept either a valid admin session cookie OR the Bearer API key."""
        user = _get_session_user(request)
        if user:
            return {"mode": "session", "username": user}
        if _bearer_matches(authorization):
            return {"mode": "api_key", "username": None}
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def require_admin_session(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> str:
        """Require an interactive admin session cookie (reject Bearer API key)."""
        user = _get_session_user(request)
        if user:
            return user
        if _bearer_matches(authorization):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin login session required for this action.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin login required.",
        )

    def require_setup_incomplete() -> None:
        if db.is_setup_complete():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Initial setup has already been completed.",
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task: asyncio.Task[None] | None = None
        if start_poller:
            task = asyncio.create_task(poller.run_forever())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title="AdGuard Guardian",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.secret_box = secret_box
    app.state.db = db
    app.state.adguard = adguard
    app.state.notifier = ha_notifier
    app.state.discovery = lan_discovery
    app.state.poller = poller

    # ------------------------------------------------------------------
    # Health & Auth
    # ------------------------------------------------------------------
    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        user = _get_session_user(request)
        return {
            "setup_complete": db.is_setup_complete(),
            "authenticated": user is not None,
            "username": user,
            "version": __version__,
        }

    @app.post("/api/v1/auth/login")
    async def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        admin = db.get_admin()
        if admin is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Setup has not been completed yet.",
            )
        stored_user, stored_hash = admin
        user_ok = secrets.compare_digest(payload.username.strip(), stored_user)
        pw_ok = verify_password(payload.password, stored_hash)
        if not (user_ok and pw_ok):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )
        token = secret_box.sign_session(stored_user, ttl_seconds=SESSION_TTL_SECONDS)
        _set_session_cookie(response, request, token)
        return {"authenticated": True, "username": stored_user}

    @app.post("/api/v1/auth/logout")
    async def logout(response: Response) -> dict[str, Any]:
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"authenticated": False}

    @app.post("/api/v1/auth/password")
    async def change_password(
        payload: PasswordChangeRequest,
        _user: str = Depends(require_admin_session),
    ) -> dict[str, Any]:
        admin = db.get_admin()
        if admin is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No admin account.")
        stored_user, stored_hash = admin
        if not verify_password(payload.current_password, stored_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect.",
            )
        db.set_admin(stored_user, hash_password(payload.new_password))
        return {"ok": True}

    # ------------------------------------------------------------------
    # First-Run Setup Wizard
    # ------------------------------------------------------------------
    @app.get("/api/v1/setup/defaults", dependencies=[Depends(require_setup_incomplete)])
    async def setup_defaults() -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        return {
            "adguard_url": rt.adguard_url or "http://192.168.1.10:9080",
            "adguard_username": rt.adguard_username,
            "ha_url": rt.ha_url,
            "ha_notify_services": ", ".join(rt.ha_notify_services),
            "poll_interval_seconds": rt.poll_interval_seconds,
            "auto_create_clients": rt.auto_create_clients,
            "ignore_ips": ", ".join(sorted(rt.ignore_ips)),
            "notify_include_flag": rt.notify_include_flag,
            "groups": rt.groups,
        }

    @app.post("/api/v1/setup/test-adguard", dependencies=[Depends(require_setup_incomplete)])
    async def setup_test_adguard(payload: TestAdGuardRequest) -> dict[str, Any]:
        try:
            return await adguard.test_connection(
                payload.adguard_url or "",
                payload.adguard_username or "",
                payload.adguard_password or "",
            )
        except AdGuardError as exc:
            return {"ok": False, "detail": str(exc)}

    @app.post("/api/v1/setup/test-ha", dependencies=[Depends(require_setup_incomplete)])
    async def setup_test_ha(payload: TestHARequest) -> dict[str, Any]:
        services = _parse_services_csv(payload.ha_notify_services or "")
        return await ha_notifier.send_test_notification(
            payload.ha_url or "",
            payload.ha_token or "",
            services,
        )

    @app.post("/api/v1/setup/complete", dependencies=[Depends(require_setup_incomplete)])
    async def setup_complete(
        payload: SetupCompleteRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        username = payload.admin_username.strip()
        if not username:
            raise HTTPException(status_code=400, detail="Admin username is required.")

        groups_payload = [g.model_dump() for g in payload.groups]
        if groups_payload:
            try:
                saved_groups = db.replace_groups(groups_payload)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            saved_groups = db.list_groups()

        db.set_admin(username, hash_password(payload.admin_password))
        db.set_config("adguard_url", payload.adguard_url.strip().rstrip("/"))
        db.set_config("adguard_username", payload.adguard_username.strip())
        if payload.adguard_password:
            db.set_config("adguard_password", payload.adguard_password, encrypted=True)
        db.set_config("ha_url", payload.ha_url.strip().rstrip("/"))
        if payload.ha_token.strip():
            db.set_config("ha_token", payload.ha_token.strip(), encrypted=True)
        db.set_config(
            "ha_notify_services",
            ",".join(_parse_services_csv(payload.ha_notify_services)),
        )
        db.set_config("poll_interval_seconds", str(payload.poll_interval_seconds))
        db.set_config("auto_create_clients", "true" if payload.auto_create_clients else "false")
        db.set_config("ignore_ips", ",".join(_parse_services_csv(payload.ignore_ips)))
        db.set_config("notify_include_flag", "true" if payload.notify_include_flag else "false")

        api_key = cfg.guardian_api_token.strip() or generate_api_key()
        db.set_config("api_key", api_key, encrypted=True)
        db.set_config("setup_complete", "true")

        _sync_adguard_client()

        token = secret_box.sign_session(username, ttl_seconds=SESSION_TTL_SECONDS)
        _set_session_cookie(response, request, token)

        return {
            "setup_complete": True,
            "username": username,
            "api_key": api_key,
            "ha_secret_line": f'adguard_guardian_auth_header: "Bearer {api_key}"',
            "groups": saved_groups,
        }

    # ------------------------------------------------------------------
    # Settings & API Key Management (Admin Session Only)
    # ------------------------------------------------------------------
    @app.get("/api/v1/settings", dependencies=[Depends(require_admin_session)])
    async def get_settings() -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        return {
            "adguard_url": rt.adguard_url,
            "adguard_username": rt.adguard_username,
            "has_adguard_password": bool(rt.adguard_password),
            "ha_url": rt.ha_url,
            "has_ha_token": bool(rt.ha_token),
            "ha_notify_services": ", ".join(rt.ha_notify_services),
            "poll_interval_seconds": rt.poll_interval_seconds,
            "auto_create_clients": rt.auto_create_clients,
            "ignore_ips": ", ".join(sorted(rt.ignore_ips)),
            "notify_include_flag": rt.notify_include_flag,
            "enable_lan_discovery": rt.enable_lan_discovery,
            "enable_online_oui": rt.enable_online_oui,
            "api_key_preview": _mask_key(rt.api_key),
            "has_api_key": bool(rt.api_key),
        }

    @app.put("/api/v1/settings", dependencies=[Depends(require_admin_session)])
    async def update_settings(payload: SettingsUpdateRequest) -> dict[str, Any]:
        if payload.adguard_url is not None:
            db.set_config("adguard_url", payload.adguard_url.strip().rstrip("/"))
        if payload.adguard_username is not None:
            db.set_config("adguard_username", payload.adguard_username.strip())
        if payload.adguard_password:
            db.set_config("adguard_password", payload.adguard_password, encrypted=True)
        if payload.ha_url is not None:
            db.set_config("ha_url", payload.ha_url.strip().rstrip("/"))
        if payload.ha_token:
            db.set_config("ha_token", payload.ha_token.strip(), encrypted=True)
        if payload.ha_notify_services is not None:
            db.set_config(
                "ha_notify_services",
                ",".join(_parse_services_csv(payload.ha_notify_services)),
            )
        if payload.poll_interval_seconds is not None:
            db.set_config("poll_interval_seconds", str(payload.poll_interval_seconds))
        if payload.auto_create_clients is not None:
            db.set_config("auto_create_clients", "true" if payload.auto_create_clients else "false")
        if payload.ignore_ips is not None:
            db.set_config("ignore_ips", ",".join(_parse_services_csv(payload.ignore_ips)))
        if payload.notify_include_flag is not None:
            db.set_config("notify_include_flag", "true" if payload.notify_include_flag else "false")
        if payload.enable_lan_discovery is not None:
            db.set_config(
                "enable_lan_discovery",
                "true" if payload.enable_lan_discovery else "false",
            )
        if payload.enable_online_oui is not None:
            db.set_config("enable_online_oui", "true" if payload.enable_online_oui else "false")

        _sync_adguard_client()
        return await get_settings()

    @app.post("/api/v1/settings/test-adguard", dependencies=[Depends(require_admin_session)])
    async def settings_test_adguard(payload: TestAdGuardRequest) -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        url = (payload.adguard_url if payload.adguard_url else rt.adguard_url).strip()
        user = (
            payload.adguard_username
            if payload.adguard_username is not None
            else rt.adguard_username
        )
        password = payload.adguard_password if payload.adguard_password else rt.adguard_password
        try:
            return await adguard.test_connection(url, user, password)
        except AdGuardError as exc:
            return {"ok": False, "detail": str(exc)}

    @app.post("/api/v1/settings/test-ha", dependencies=[Depends(require_admin_session)])
    async def settings_test_ha(payload: TestHARequest) -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        ha_url = (payload.ha_url if payload.ha_url else rt.ha_url).strip()
        ha_token = payload.ha_token if payload.ha_token else rt.ha_token
        services = (
            _parse_services_csv(payload.ha_notify_services)
            if payload.ha_notify_services is not None
            else rt.ha_notify_services
        )
        return await ha_notifier.send_test_notification(ha_url, ha_token, services)

    @app.get("/api/v1/settings/api-key", dependencies=[Depends(require_admin_session)])
    async def reveal_api_key() -> dict[str, Any]:
        api_key = db.get_all_runtime_config(cfg).api_key
        return {
            "api_key": api_key,
            "ha_secret_line": f'adguard_guardian_auth_header: "Bearer {api_key}"',
        }

    @app.post("/api/v1/settings/rotate-api-key", dependencies=[Depends(require_admin_session)])
    async def rotate_api_key() -> dict[str, Any]:
        new_key = generate_api_key()
        db.set_config("api_key", new_key, encrypted=True)
        return {
            "api_key": new_key,
            "api_key_preview": _mask_key(new_key),
            "ha_secret_line": f'adguard_guardian_auth_header: "Bearer {new_key}"',
        }

    # ------------------------------------------------------------------
    # Status, Polling & Devices (Session OR API Key)
    # ------------------------------------------------------------------
    @app.get("/api/v1/status", dependencies=[Depends(require_auth)])
    async def get_status() -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        devices = db.list_devices()
        counts = {s: 0 for s in VALID_STATUSES}
        for d in devices:
            st = d.get("status")
            if st in counts:
                counts[st] += 1
        return {
            "version": __version__,
            "setup_complete": rt.setup_complete,
            "adguard_reachable": poller.adguard_reachable,
            "last_poll_at": poller.last_poll_at,
            "last_error": poller.last_error,
            "last_result": poller.last_result.to_dict() if poller.last_result else None,
            "poll_interval_seconds": rt.poll_interval_seconds,
            "ha_configured": ha_notifier.enabled,
            "notify_include_flag": rt.notify_include_flag,
            "counts": counts,
            "groups": rt.groups,
        }

    @app.post("/api/v1/poll", dependencies=[Depends(require_auth)])
    async def trigger_poll() -> dict[str, Any]:
        result = await poller.poll_once(force_discovery=True)
        return result.to_dict()

    @app.get("/api/v1/devices", dependencies=[Depends(require_auth)])
    async def list_devices(
        device_status: str | None = Query(default=None, alias="status"),
    ) -> dict[str, Any]:
        if device_status and device_status not in VALID_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid status filter: {device_status!r}",
            )
        rt = db.get_all_runtime_config(cfg)
        devices = db.list_devices(status=device_status)
        for dev in devices:
            proposed = propose_group_for_ip(dev["ip"], rt.groups)
            dev["proposed_group"] = proposed["name"] if proposed else None
            dev["proposed_group_slug"] = proposed["slug"] if proposed else None
            dev["proposed_group_icon"] = proposed["icon"] if proposed else None
        return {"devices": devices}

    @app.put("/api/v1/devices/{ip}", dependencies=[Depends(require_auth)])
    async def update_device_name(ip: str, payload: DeviceNameRequest) -> dict[str, Any]:
        validated_ip = _validate_ip(ip)
        assigned_group = (
            db.get_all_runtime_config(cfg).resolve_group_name(payload.assigned_group)
            if payload.assigned_group
            else None
        )
        device = db.set_device_name(
            validated_ip,
            payload.display_name,
            assigned_group=assigned_group,
        )
        return {"device": device}

    @app.post("/api/v1/actions/classify", dependencies=[Depends(require_auth)])
    async def classify_device(payload: ClassifyRequest) -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        if payload.action_id:
            action, raw_ip, raw_group = _parse_action_id(payload.action_id)
        else:
            if not payload.action or not payload.ip:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Provide either 'action_id' or both 'ip' and 'action'.",
                )
            action = payload.action
            raw_ip = payload.ip
            raw_group = payload.group

        ip = _validate_ip(raw_ip)

        if action == "flag":
            try:
                removal = await adguard.remove_ip_from_all_groups(ip)
            except AdGuardError as exc:
                raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
            device = db.set_status(ip, "flagged", assigned_group=None)
            if payload.display_name is not None:
                device = db.set_device_name(ip, payload.display_name)
            return {
                "action": "flag",
                "removed_from": removal["removed_from"],
                "deleted_clients": removal["deleted_clients"],
                "device": device,
            }

        if action == "ignore":
            try:
                removal = await adguard.remove_ip_from_all_groups(ip)
            except AdGuardError as exc:
                raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
            device = db.set_status(ip, "ignored", assigned_group=None)
            if payload.display_name is not None:
                device = db.set_device_name(ip, payload.display_name)
            return {
                "action": "ignore",
                "removed_from": removal["removed_from"],
                "deleted_clients": removal["deleted_clients"],
                "device": device,
            }

        if not raw_group or not raw_group.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Group is required when action is 'assign'.",
            )
        group_name = rt.resolve_group_name(raw_group)

        try:
            adguard_result = await adguard.assign_ip(ip, group_name)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        device = db.set_status(ip, "assigned", assigned_group=group_name)
        if payload.display_name is not None:
            device = db.set_device_name(ip, payload.display_name, assigned_group=group_name)
        return {
            "action": "assign",
            "group": group_name,
            "slug": rt.resolve_group_slug(group_name),
            "created_client": adguard_result["created"],
            "removed_from": adguard_result["removed_from"],
            "deleted_clients": adguard_result.get("deleted_clients", []),
            "warnings": adguard_result["warnings"],
            "device": device,
        }

    # ------------------------------------------------------------------
    # Groups Management
    # ------------------------------------------------------------------
    @app.get("/api/v1/groups", dependencies=[Depends(require_auth)])
    async def list_groups() -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        try:
            data = await adguard.get_clients()
            poller.adguard_reachable = True
        except AdGuardError as exc:
            poller.adguard_reachable = False
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        clients_by_name = {c.get("name"): c for c in data["clients"]}
        groups_out: list[dict[str, Any]] = []
        seen_names: set[str] = set()

        for grp in rt.groups:
            name = grp["name"]
            seen_names.add(name)
            client = clients_by_name.get(name)
            groups_out.append(
                {
                    "slug": grp["slug"],
                    "name": name,
                    "notify_action": bool(grp.get("notify_action")),
                    "sort_order": grp.get("sort_order", 0),
                    "icon": grp.get("icon") or default_icon_for_group(grp["slug"], name),
                    "ip_range": grp.get("ip_range") or "",
                    "configured": True,
                    "exists": client is not None,
                    "ids": list(client.get("ids") or []) if client else [],
                    "blocked_services": list(client.get("blocked_services") or []) if client else [],
                    "use_global_blocked_services": (
                        bool(client.get("use_global_blocked_services", True)) if client else None
                    ),
                }
            )

        for client in data["clients"]:
            name = client.get("name") or ""
            if name in seen_names:
                continue
            groups_out.append(
                {
                    "slug": None,
                    "name": name,
                    "notify_action": False,
                    "sort_order": 999,
                    "icon": default_icon_for_group("", name),
                    "ip_range": "",
                    "configured": False,
                    "exists": True,
                    "ids": list(client.get("ids") or []),
                    "blocked_services": list(client.get("blocked_services") or []),
                    "use_global_blocked_services": bool(
                        client.get("use_global_blocked_services", True)
                    ),
                }
            )

        auto_map: dict[str, str] = {}
        for auto in data["auto_clients"]:
            ip = str(auto.get("ip") or "").strip()
            hostname = str(auto.get("name") or "").strip()
            if ip and hostname:
                auto_map[ip] = hostname

        tracked_map: dict[str, dict[str, Any]] = {}
        for tracked in db.list_devices():
            ip = str(tracked.get("ip") or "").strip()
            if ip:
                tracked_map[ip] = tracked

        all_ips = set(auto_map.keys()) | set(tracked_map.keys())
        for grp in groups_out:
            for ident in grp.get("ids") or []:
                s = str(ident).strip()
                if "/" not in s:
                    all_ips.add(s)

        ip_hostnames: dict[str, str] = {}
        ip_details: dict[str, dict[str, Any]] = {}
        for ip in all_ips:
            t = tracked_map.get(ip) or {}
            display_name = str(t.get("display_name") or "").strip()
            upnp_name = str(t.get("upnp_name") or "").strip()
            auto_name = auto_map.get(ip, "")
            hostname = str(t.get("hostname") or "").strip()
            label = display_name or auto_name or upnp_name or hostname
            if label:
                ip_hostnames[ip] = label
            ip_details[ip] = {
                "display_name": display_name or None,
                "hostname": auto_name or hostname or None,
                "upnp_name": upnp_name or None,
                "mac": t.get("mac"),
                "vendor": t.get("vendor"),
                "is_randomized_mac": bool(t.get("is_randomized_mac")),
                "label": label or None,
            }

        return {"groups": groups_out, "ip_hostnames": ip_hostnames, "ip_details": ip_details}

    @app.post(
        "/api/v1/groups",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_admin_session)],
    )
    async def create_group(payload: GroupInput) -> dict[str, Any]:
        try:
            group = db.create_group(
                payload.slug,
                payload.name,
                notify_action=payload.notify_action,
                icon=payload.icon,
                ip_range=payload.ip_range,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A group with that slug or AdGuard name already exists.",
            ) from exc
        return {"group": group}

    @app.put("/api/v1/groups/{slug}", dependencies=[Depends(require_admin_session)])
    async def update_group(slug: str, payload: GroupUpdateInput) -> dict[str, Any]:
        try:
            updated = db.update_group(
                slug,
                name=payload.name,
                notify_action=payload.notify_action,
                sort_order=payload.sort_order,
                icon=payload.icon,
                ip_range=payload.ip_range,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Another group already uses that AdGuard name.",
            ) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Group '{slug}' not found.")
        return {"group": updated}

    @app.delete("/api/v1/groups/{slug}", dependencies=[Depends(require_admin_session)])
    async def delete_group(slug: str) -> dict[str, Any]:
        if not db.delete_group(slug):
            raise HTTPException(status_code=404, detail=f"Group '{slug}' not found.")
        return {"deleted": slug.strip().lower()}

    @app.post("/api/v1/groups/{group}/services", dependencies=[Depends(require_auth)])
    async def set_group_services(
        group: str,
        payload: ServicesUpdateRequest,
    ) -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        group_name = rt.resolve_group_name(group)
        try:
            updated = await adguard.update_blocked_services(group_name, payload.services)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        return {
            "group": group_name,
            "slug": rt.resolve_group_slug(group_name),
            "ids": list(updated.get("ids") or []),
            "blocked_services": list(updated.get("blocked_services") or []),
            "use_global_blocked_services": bool(updated.get("use_global_blocked_services", False)),
        }

    @app.delete("/api/v1/groups/{group}/ips/{ip}", dependencies=[Depends(require_auth)])
    async def remove_group_ip(group: str, ip: str) -> dict[str, Any]:
        rt = db.get_all_runtime_config(cfg)
        validated_ip = _validate_ip(ip)
        group_name = rt.resolve_group_name(group)
        try:
            updated = await adguard.remove_ip(validated_ip, group_name)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except LastIdentifierError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        existing = db.get_device(validated_ip)
        if existing and existing.get("status") == "assigned":
            db.set_status(validated_ip, "pending", assigned_group=None)

        return {
            "group": group_name,
            "removed_ip": validated_ip,
            "ids": list(updated.get("ids") or []),
            "deleted_client": bool(updated.get("deleted_client", False)),
        }

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        async def serve_index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

        @app.get("/favicon.ico", include_in_schema=False)
        async def serve_favicon() -> FileResponse:
            return FileResponse(STATIC_DIR / "favicon.ico", media_type="image/x-icon")

        @app.get("/apple-touch-icon.png", include_in_schema=False)
        async def serve_apple_touch_icon() -> FileResponse:
            return FileResponse(STATIC_DIR / "apple-touch-icon.png", media_type="image/png")

    return app

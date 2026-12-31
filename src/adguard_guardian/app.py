"""FastAPI application factory and API v1 routes for AdGuard Guardian."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import secrets
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

from adguard_guardian import __version__
from adguard_guardian.adguard import (
    AdGuardClient,
    AdGuardError,
    ClientNotFoundError,
    LastIdentifierError,
)
from adguard_guardian.config import Settings
from adguard_guardian.db import VALID_STATUSES, GuardianDB
from adguard_guardian.ha import HomeAssistantNotifier
from adguard_guardian.poller import DevicePoller

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ClassifyRequest(BaseModel):
    """Accepts either HA notification action_id or structured fields."""

    action_id: str | None = None
    ip: str | None = None
    action: Literal["assign", "flag", "ignore"] | None = None
    group: str | None = None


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


def create_app(
    settings: Settings | None = None,
    *,
    start_poller: bool = True,
    adguard_client: AdGuardClient | None = None,
    notifier: HomeAssistantNotifier | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or Settings()
    db = GuardianDB(cfg.db_path)
    adguard = adguard_client or AdGuardClient(
        base_url=cfg.adguard_url,
        username=cfg.adguard_username,
        password=cfg.adguard_password,
        auto_create_clients=cfg.auto_create_clients,
        timezone=cfg.tz,
    )
    ha_notifier = notifier or HomeAssistantNotifier(cfg)
    poller = DevicePoller(cfg, adguard, db, ha_notifier)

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
    app.state.db = db
    app.state.adguard = adguard
    app.state.notifier = ha_notifier
    app.state.poller = poller

    def require_auth(authorization: str | None = Header(default=None)) -> None:
        expected = cfg.guardian_api_token.strip()
        if not expected:
            return
        if not authorization:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not secrets.compare_digest(token.strip(), expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/status", dependencies=[Depends(require_auth)])
    async def get_status() -> dict[str, Any]:
        devices = db.list_devices()
        counts = {s: 0 for s in VALID_STATUSES}
        for d in devices:
            st = d.get("status")
            if st in counts:
                counts[st] += 1
        return {
            "version": __version__,
            "adguard_reachable": poller.adguard_reachable,
            "last_poll_at": poller.last_poll_at,
            "last_error": poller.last_error,
            "last_result": poller.last_result.to_dict() if poller.last_result else None,
            "poll_interval_seconds": cfg.poll_interval_seconds,
            "ha_configured": ha_notifier.enabled,
            "auth_enabled": bool(cfg.guardian_api_token.strip()),
            "counts": counts,
            "groups": [{"slug": slug, "name": name} for slug, name in cfg.groups.items()],
        }

    @app.post("/api/v1/poll", dependencies=[Depends(require_auth)])
    async def trigger_poll() -> dict[str, Any]:
        result = await poller.poll_once()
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
        return {"devices": db.list_devices(status=device_status)}

    @app.post("/api/v1/actions/classify", dependencies=[Depends(require_auth)])
    async def classify_device(payload: ClassifyRequest) -> dict[str, Any]:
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
            device = db.set_status(ip, "flagged", assigned_group=None)
            return {"action": "flag", "device": device}

        if action == "ignore":
            device = db.set_status(ip, "ignored", assigned_group=None)
            return {"action": "ignore", "device": device}

        if not raw_group or not raw_group.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Group is required when action is 'assign'.",
            )
        group_name = cfg.resolve_group_name(raw_group)

        try:
            adguard_result = await adguard.assign_ip(ip, group_name)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        device = db.set_status(ip, "assigned", assigned_group=group_name)
        return {
            "action": "assign",
            "group": group_name,
            "slug": cfg.resolve_group_slug(group_name),
            "created_client": adguard_result["created"],
            "removed_from": adguard_result["removed_from"],
            "warnings": adguard_result["warnings"],
            "device": device,
        }

    @app.get("/api/v1/groups", dependencies=[Depends(require_auth)])
    async def list_groups() -> dict[str, Any]:
        try:
            data = await adguard.get_clients()
            poller.adguard_reachable = True
        except AdGuardError as exc:
            poller.adguard_reachable = False
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        clients_by_name = {c.get("name"): c for c in data["clients"]}
        groups_out: list[dict[str, Any]] = []
        seen_names: set[str] = set()

        for slug, name in cfg.groups.items():
            seen_names.add(name)
            client = clients_by_name.get(name)
            groups_out.append(
                {
                    "slug": slug,
                    "name": name,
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
                    "configured": False,
                    "exists": True,
                    "ids": list(client.get("ids") or []),
                    "blocked_services": list(client.get("blocked_services") or []),
                    "use_global_blocked_services": bool(
                        client.get("use_global_blocked_services", True)
                    ),
                }
            )

        return {"groups": groups_out}

    @app.post("/api/v1/groups/{group}/services", dependencies=[Depends(require_auth)])
    async def set_group_services(
        group: str,
        payload: ServicesUpdateRequest,
    ) -> dict[str, Any]:
        group_name = cfg.resolve_group_name(group)
        try:
            updated = await adguard.update_blocked_services(group_name, payload.services)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        return {
            "group": group_name,
            "slug": cfg.resolve_group_slug(group_name),
            "ids": list(updated.get("ids") or []),
            "blocked_services": list(updated.get("blocked_services") or []),
            "use_global_blocked_services": bool(updated.get("use_global_blocked_services", False)),
        }

    @app.delete("/api/v1/groups/{group}/ips/{ip}", dependencies=[Depends(require_auth)])
    async def remove_group_ip(group: str, ip: str) -> dict[str, Any]:
        validated_ip = _validate_ip(ip)
        group_name = cfg.resolve_group_name(group)
        try:
            updated = await adguard.remove_ip(validated_ip, group_name)
        except ClientNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except LastIdentifierError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except AdGuardError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        return {
            "group": group_name,
            "removed_ip": validated_ip,
            "ids": list(updated.get("ids") or []),
        }

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        async def serve_index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app

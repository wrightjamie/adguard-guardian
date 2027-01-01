"""Async AdGuard Home API client with serialized read-modify-write updates."""

from __future__ import annotations

import asyncio
import copy
import ipaddress
import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class AdGuardError(Exception):
    """Base error for AdGuard Home API failures."""


class ClientNotFoundError(AdGuardError):
    """Raised when a target AdGuard persistent client does not exist."""


class LastIdentifierError(AdGuardError):
    """Raised when removing an IP would leave a persistent client with no identifiers."""


def is_ip_known(ip: str, persistent_clients: list[dict[str, Any]]) -> str | None:
    """Return the persistent client name matching ``ip`` (exact or CIDR), else ``None``."""
    try:
        target_ip = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None

    for client in persistent_clients:
        name = client.get("name") or ""
        for identifier in client.get("ids") or []:
            ident = str(identifier).strip()
            if not ident:
                continue
            if ident == str(target_ip):
                return name
            if "/" in ident:
                try:
                    network = ipaddress.ip_network(ident, strict=False)
                except ValueError:
                    continue
                if target_ip in network:
                    return name
    return None


class AdGuardClient:
    """Single-writer async client for AdGuard Home's control API."""

    def __init__(
        self,
        base_url: str,
        username: str = "",
        password: str = "",
        *,
        auto_create_clients: bool = True,
        timezone: str = "Europe/Dublin",
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.auto_create_clients = auto_create_clients
        self.timezone = timezone
        self.timeout = timeout
        self._lock = asyncio.Lock()
        self._external_client = http_client

    def reconfigure(
        self,
        *,
        base_url: str,
        username: str,
        password: str,
        auto_create_clients: bool,
        timezone: str | None = None,
    ) -> None:
        """Apply updated connection settings live without restarting."""
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.auto_create_clients = auto_create_clients
        if timezone:
            self.timezone = timezone

    def _build_client(self) -> httpx.AsyncClient:
        auth = (
            httpx.BasicAuth(self.username, self.password)
            if self.username or self.password
            else None
        )
        return httpx.AsyncClient(
            base_url=self.base_url,
            auth=auth,
            timeout=self.timeout,
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        if not self.base_url:
            raise AdGuardError("AdGuard Home URL is not configured yet.")

        async def _send(client: httpx.AsyncClient) -> httpx.Response:
            response = await client.request(method, path, params=params, json=json_body)
            if response.status_code >= 400:
                raise AdGuardError(
                    f"AdGuard API {method} {path} failed ({response.status_code}): {response.text}"
                )
            return response

        try:
            if self._external_client is not None:
                return await _send(self._external_client)
            async with self._build_client() as client:
                return await _send(client)
        except httpx.HTTPError as exc:
            raise AdGuardError(f"AdGuard API request error on {method} {path}: {exc}") from exc

    async def test_connection(
        self,
        url: str,
        username: str = "",
        password: str = "",
    ) -> dict[str, Any]:
        """Validate AdGuard credentials against ``GET /control/clients``."""
        target = url.strip().rstrip("/")
        if not target:
            raise AdGuardError("AdGuard Home URL is required.")
        auth = httpx.BasicAuth(username, password) if username or password else None
        try:
            async with httpx.AsyncClient(base_url=target, auth=auth, timeout=self.timeout) as c:
                resp = await c.get("/control/clients")
                if resp.status_code == 401:
                    raise AdGuardError("Authentication failed (401): check username and password.")
                if resp.status_code >= 400:
                    raise AdGuardError(
                        f"AdGuard returned HTTP {resp.status_code}: {resp.text[:200]}"
                    )
                data = resp.json()
        except httpx.HTTPError as exc:
            raise AdGuardError(f"Could not reach AdGuard Home: {exc}") from exc
        except ValueError as exc:
            raise AdGuardError("Unexpected non-JSON response from AdGuard Home.") from exc

        clients = data.get("clients") or []
        return {
            "ok": True,
            "client_count": len(clients),
            "existing_clients": [str(item.get("name") or "") for item in clients if item.get("name")],
        }

    async def get_clients(self) -> dict[str, Any]:
        """Fetch persistent and auto-discovered clients from AdGuard Home."""
        resp = await self._request("GET", "/control/clients")
        data = resp.json()
        return {
            "clients": data.get("clients") or [],
            "auto_clients": data.get("auto_clients") or [],
            "supported_tags": data.get("supported_tags") or [],
        }

    async def get_recent_querylog_entries(self, limit: int = 100) -> list[dict[str, Any]]:
        """Fetch recent query log entries (best-effort)."""
        try:
            resp = await self._request("GET", "/control/querylog", params={"limit": limit})
            data = resp.json()
            return data.get("data") or []
        except AdGuardError as exc:
            logger.warning("Failed to fetch querylog entries: %s", exc)
            return []

    async def get_recent_domains(
        self,
        ip: str,
        limit: int = 50,
        max_domains: int = 5,
    ) -> list[str]:
        """Return up to ``max_domains`` unique recently queried domains for exact IP."""
        try:
            resp = await self._request(
                "GET",
                "/control/querylog",
                params={"search": ip, "limit": limit},
            )
            entries = resp.json().get("data") or []
        except (AdGuardError, ValueError) as exc:
            logger.warning("Failed to fetch querylog clues for %s: %s", ip, exc)
            return []

        domains: list[str] = []
        for entry in entries:
            if str(entry.get("client") or "").strip() != ip:
                continue
            question = entry.get("question") or {}
            name = str(question.get("name") or "").strip().rstrip(".")
            if name and name not in domains:
                domains.append(name)
                if len(domains) >= max_domains:
                    break
        return domains

    @staticmethod
    def _find_client(clients: list[dict[str, Any]], group_name: str) -> dict[str, Any] | None:
        for client in clients:
            if client.get("name") == group_name:
                return client
        return None

    def _ensure_schedule(self, client_data: dict[str, Any]) -> None:
        schedule = client_data.get("blocked_services_schedule")
        if not isinstance(schedule, dict) or not schedule.get("time_zone"):
            client_data["blocked_services_schedule"] = {"time_zone": self.timezone}

    async def _post_update(self, original_name: str, updated_data: dict[str, Any]) -> None:
        await self._request(
            "POST",
            "/control/clients/update",
            json_body={"name": original_name, "data": updated_data},
        )

    async def _post_add(self, client_data: dict[str, Any]) -> None:
        await self._request("POST", "/control/clients/add", json_body=client_data)

    async def _post_delete(self, name: str) -> None:
        await self._request("POST", "/control/clients/delete", json_body={"name": name})

    async def assign_ip(
        self,
        ip: str,
        group_name: str,
        *,
        move_from_other_groups: bool = True,
    ) -> dict[str, Any]:
        """Append ``ip`` to ``group_name`` via locked read-modify-write.

        Removes ``ip`` from any other persistent client *before* adding/updating
        ``group_name`` because AdGuard Home rejects duplicate IPs across clients.
        """
        cleaned_ip = ip.strip()
        warnings: list[str] = []
        removed_from: list[str] = []
        deleted_clients: list[str] = []
        rollback_ops: list[tuple[str, dict[str, Any]]] = []

        async with self._lock:
            payload = await self.get_clients()
            clients = payload["clients"]
            target = self._find_client(clients, group_name)
            if target is None and not self.auto_create_clients:
                raise ClientNotFoundError(f"AdGuard client '{group_name}' not found")

            if move_from_other_groups:
                for other in clients:
                    other_name = other.get("name") or ""
                    if other_name == group_name:
                        continue
                    other_ids = list(other.get("ids") or [])
                    if cleaned_ip not in other_ids:
                        continue
                    remaining = [i for i in other_ids if i != cleaned_ip]
                    if remaining:
                        other_updated = copy.deepcopy(other)
                        other_updated["ids"] = remaining
                        self._ensure_schedule(other_updated)
                        await self._post_update(other_name, other_updated)
                        rollback_ops.append(("update", copy.deepcopy(other)))
                    else:
                        await self._post_delete(other_name)
                        deleted_clients.append(other_name)
                        rollback_ops.append(("add", copy.deepcopy(other)))
                    removed_from.append(other_name)

            created = False
            try:
                if target is None:
                    new_client: dict[str, Any] = {
                        "name": group_name,
                        "ids": [cleaned_ip],
                        "use_global_settings": True,
                        "use_global_blocked_services": False,
                        "blocked_services": [],
                        "blocked_services_schedule": {"time_zone": self.timezone},
                    }
                    await self._post_add(new_client)
                    result_client = new_client
                    created = True
                else:
                    updated = copy.deepcopy(target)
                    ids = list(updated.get("ids") or [])
                    if cleaned_ip not in ids:
                        ids.append(cleaned_ip)
                        updated["ids"] = ids
                        self._ensure_schedule(updated)
                        await self._post_update(group_name, updated)
                    result_client = updated
            except AdGuardError:
                for op, snapshot in reversed(rollback_ops):
                    try:
                        self._ensure_schedule(snapshot)
                        if op == "update":
                            await self._post_update(snapshot["name"], snapshot)
                        elif op == "add":
                            await self._post_add(snapshot)
                    except AdGuardError as rb_exc:
                        logger.warning(
                            "Rollback %s for '%s' failed: %s",
                            op,
                            snapshot.get("name"),
                            rb_exc,
                        )
                raise

        return {
            "group": group_name,
            "ip": cleaned_ip,
            "created": created,
            "removed_from": removed_from,
            "deleted_clients": deleted_clients,
            "warnings": warnings,
            "client": result_client,
        }

    async def update_blocked_services(
        self,
        group_name: str,
        services: list[str],
    ) -> dict[str, Any]:
        """Set ``blocked_services`` on ``group_name`` while preserving live IPs & fields."""
        normalized = sorted({s.strip() for s in services if s and s.strip()})

        async with self._lock:
            payload = await self.get_clients()
            target = self._find_client(payload["clients"], group_name)
            if target is None:
                raise ClientNotFoundError(f"AdGuard client '{group_name}' not found")

            updated = copy.deepcopy(target)
            updated["use_global_blocked_services"] = False
            updated["blocked_services"] = normalized
            self._ensure_schedule(updated)
            await self._post_update(group_name, updated)

        return updated

    async def remove_ip(self, ip: str, group_name: str) -> dict[str, Any]:
        """Remove ``ip`` from ``group_name`` via locked read-modify-write.

        If removing ``ip`` leaves ``group_name`` with no identifiers, deletes the
        empty AdGuard persistent client (it will be auto-recreated on next assign).
        """
        cleaned_ip = ip.strip()

        async with self._lock:
            payload = await self.get_clients()
            target = self._find_client(payload["clients"], group_name)
            if target is None:
                raise ClientNotFoundError(f"AdGuard client '{group_name}' not found")

            updated = copy.deepcopy(target)
            ids = list(updated.get("ids") or [])
            if cleaned_ip not in ids:
                return updated

            remaining = [i for i in ids if i != cleaned_ip]
            if not remaining:
                await self._post_delete(group_name)
                return {"name": group_name, "ids": [], "deleted_client": True}

            updated["ids"] = remaining
            self._ensure_schedule(updated)
            await self._post_update(group_name, updated)

        return updated

    async def remove_ip_from_all_groups(self, ip: str) -> dict[str, Any]:
        """Remove exact ``ip`` from every AdGuard persistent client that contains it."""
        cleaned_ip = ip.strip()
        removed_from: list[str] = []
        deleted_clients: list[str] = []

        async with self._lock:
            payload = await self.get_clients()
            for client in payload["clients"]:
                name = client.get("name") or ""
                ids = list(client.get("ids") or [])
                if cleaned_ip not in ids:
                    continue
                remaining = [i for i in ids if i != cleaned_ip]
                if remaining:
                    updated = copy.deepcopy(client)
                    updated["ids"] = remaining
                    self._ensure_schedule(updated)
                    await self._post_update(name, updated)
                else:
                    await self._post_delete(name)
                    deleted_clients.append(name)
                removed_from.append(name)

        return {
            "ip": cleaned_ip,
            "removed_from": removed_from,
            "deleted_clients": deleted_clients,
        }

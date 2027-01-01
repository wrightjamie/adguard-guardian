"""LAN device discovery: ARP MAC lookup, OUI vendor resolution, and UPnP/SSDP names."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import logging
import re
import socket
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

if TYPE_CHECKING:
    from adguard_guardian.db import GuardianDB

logger = logging.getLogger(__name__)

_HEX_MAC_RE = re.compile(r"^[0-9A-F]{12}$")
_LOCATION_RE = re.compile(r"(?im)^LOCATION:\s*(\S+)")
_FRIENDLY_NAME_RE = re.compile(r"<friendlyName>([^<]+)</friendlyName>", re.IGNORECASE)
_MODEL_NAME_RE = re.compile(r"<modelName>([^<]+)</modelName>", re.IGNORECASE)

SSDP_MULTICAST_ADDR = "239.255.255.250"
SSDP_PORT = 1900
SSDP_CACHE_TTL_SECONDS = 300.0
OUI_LOOKUP_URL = "https://api.maclookup.app/v2/macs/{prefix}"

# Curated offline OUI prefix table (6 uppercase hex chars -> concise vendor name).
BUILTIN_OUI_VENDORS: dict[str, str] = {
    # Synology & VMM
    "001132": "Synology",
    "021132": "Synology VMM",
    # TP-Link
    "186945": "TP-Link",
    "C006C3": "TP-Link",
    "1C3BF3": "TP-Link",
    "50C7BF": "TP-Link",
    "B0BE76": "TP-Link",
    "E4C32A": "TP-Link",
    # Samsung
    "28E6A9": "Samsung",
    "6407F6": "Samsung",
    "D022BE": "Samsung",
    "CC07AB": "Samsung",
    # LG
    "D48D26": "LG",
    "A823FE": "LG",
    "785DC8": "LG",
    # Amazon & Blink
    "B47C9C": "Amazon",
    "E8D87E": "Amazon",
    "1C4D66": "Amazon",
    "08A6BC": "Amazon",
    "F0F0A4": "Amazon",
    "44650D": "Amazon",
    "74AB93": "Blink (Amazon)",
    # IoT / Microcontrollers / Smart Home
    "08F9E0": "Espressif (IoT)",
    "2043A8": "Espressif (IoT)",
    "AC1518": "Espressif (IoT)",
    "246F28": "Espressif (IoT)",
    "30AEA4": "Espressif (IoT)",
    "A4CF12": "Espressif (IoT)",
    "C8F09E": "Espressif (IoT)",
    "708976": "Tuya Smart",
    "D81F12": "Tuya Smart",
    "10D561": "Tuya Smart",
    "A457A0": "SAMJIN (SmartThings)",
    "001788": "Philips Hue",
    "ECB5FA": "Philips Hue",
    "B8E937": "Sonos",
    "5CAAFD": "Sonos",
    "000E58": "Sonos",
    # Printers / Embedded / Networking
    "3C2AF4": "Brother",
    "008077": "Brother",
    "102C6B": "AMPAK",
    "7CAADE": "AltoBeam",
    "88AEDD": "ECS",
    "7483C2": "Ubiquiti",
    "F09FC2": "Ubiquiti",
    # Apple / Google / Consoles / PCs
    "3C22FB": "Apple",
    "F01898": "Apple",
    "A483E7": "Apple",
    "F4F5D8": "Google",
    "546009": "Google",
    "30FD38": "Google",
    "98B6E9": "Nintendo",
    "7CBB8A": "Nintendo",
    "E0E751": "Nintendo",
    "280DFC": "Sony",
    "BC60A7": "Sony",
    "00D9D1": "Sony",
    "7CED8D": "Microsoft",
    "281878": "Microsoft",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "2CCF67": "Raspberry Pi",
    "D83134": "Roku",
    "B0A737": "Roku",
    "001B21": "Intel",
    "3C970E": "Intel",
    "507B9D": "Lenovo",
}


def normalize_mac(raw: str) -> str | None:
    """Validate and normalize a MAC address to ``AA:BB:CC:DD:EE:FF``."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", str(raw or "")).upper()
    if not _HEX_MAC_RE.match(cleaned):
        return None
    if cleaned in ("000000000000", "FFFFFFFFFFFF"):
        return None
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def mac_prefix(mac: str) -> str:
    """Return the 6-character uppercase OUI prefix for a normalized MAC."""
    return mac.replace(":", "").upper()[:6]


def is_randomized_mac(mac: str) -> bool:
    """Return True if bit 1 of the first octet (locally administered) is set."""
    normalized = normalize_mac(mac)
    if normalized is None:
        return False
    first_byte = int(normalized[:2], 16)
    return (first_byte & 0x02) != 0


def read_arp_table(arp_path: Path = Path("/proc/net/arp")) -> dict[str, str]:
    """Read Linux ``/proc/net/arp`` and return ``{ip: AA:BB:CC:DD:EE:FF}``."""
    try:
        content = arp_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}

    result: dict[str, str] = {}
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        raw_ip, _hw_type, flags, raw_mac = parts[0], parts[1], parts[2], parts[3]
        if flags == "0x0":
            continue
        try:
            ip_obj = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            continue
        if ip_obj.version != 4 or not ip_obj.is_private:
            continue
        mac = normalize_mac(raw_mac)
        if mac is not None:
            result[str(ip_obj)] = mac
    return result


def is_private_lan_url(url: str) -> bool:
    """Guard SSDP XML fetches against SSRF by allowing only private-LAN HTTP URLs."""
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        return False
    try:
        host_ip = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return False
    return host_ip.is_private and not host_ip.is_loopback and not host_ip.is_link_local


def parse_ssdp_xml(xml_text: str) -> str | None:
    """Extract a concise device label from a UPnP device description XML."""
    friendly_match = _FRIENDLY_NAME_RE.search(xml_text)
    model_match = _MODEL_NAME_RE.search(xml_text)
    friendly = html.unescape(friendly_match.group(1)).strip() if friendly_match else ""
    model = html.unescape(model_match.group(1)).strip() if model_match else ""

    if friendly and model and model.lower() not in friendly.lower():
        return f"{friendly} ({model})"[:120]
    if friendly:
        return friendly[:120]
    if model:
        return model[:120]
    return None


def _ssdp_msearch_sync(timeout: float = 1.5) -> dict[str, str]:
    """Send a UDP SSDP M-SEARCH multicast and collect ``{ip: location_url}``."""
    payload = (
        f"M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_MULTICAST_ADDR}:{SSDP_PORT}\r\n"
        f'MAN: "ssdp:discover"\r\n'
        f"MX: 1\r\n"
        f"ST: ssdp:all\r\n"
        f"\r\n"
    ).encode("ascii")

    locations: dict[str, str] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.4)
        sock.sendto(payload, (SSDP_MULTICAST_ADDR, SSDP_PORT))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            ip = str(addr[0])
            if ip in locations:
                continue
            text = data.decode("utf-8", errors="ignore")
            match = _LOCATION_RE.search(text)
            if match:
                loc = match.group(1).strip()
                if is_private_lan_url(loc):
                    locations[ip] = loc
    except OSError as exc:
        logger.debug("SSDP multicast unavailable: %s", exc)
    finally:
        sock.close()
    return locations


async def discover_ssdp_names(
    timeout: float = 1.5,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, str]:
    """Discover UPnP/SSDP friendly device names on the local network."""
    locations = await asyncio.to_thread(_ssdp_msearch_sync, timeout)
    if not locations:
        return {}

    async def _fetch_one(client: httpx.AsyncClient, ip: str, url: str) -> tuple[str, str | None]:
        try:
            resp = await client.get(url)
            if resp.status_code < 400:
                return ip, parse_ssdp_xml(resp.text)
        except httpx.HTTPError:
            pass
        return ip, None

    if http_client is not None:
        pairs = await asyncio.gather(
            *(_fetch_one(http_client, ip, url) for ip, url in locations.items())
        )
    else:
        async with httpx.AsyncClient(timeout=2.0) as client:
            pairs = await asyncio.gather(
                *(_fetch_one(client, ip, url) for ip, url in locations.items())
            )

    return {ip: name for ip, name in pairs if name}


class LanDiscoveryService:
    """Combines ARP MACs, cached/online OUI vendor lookups, and UPnP/SSDP names."""

    def __init__(
        self,
        *,
        arp_path: Path = Path("/proc/net/arp"),
        http_client: httpx.AsyncClient | None = None,
        ssdp_discoverer: Callable[[], Awaitable[dict[str, str]]] | None = None,
        ssdp_ttl_seconds: float = SSDP_CACHE_TTL_SECONDS,
    ) -> None:
        self.arp_path = arp_path
        self._http_client = http_client
        self._ssdp_discoverer = ssdp_discoverer
        self.ssdp_ttl_seconds = ssdp_ttl_seconds
        self._ssdp_cache: dict[str, str] = {}
        self._ssdp_updated_at: float = 0.0
        self._oui_lock = asyncio.Lock()

    async def resolve_vendor(
        self,
        mac: str,
        db: GuardianDB,
        *,
        online_enabled: bool = True,
    ) -> tuple[str | None, bool]:
        """Resolve ``(vendor, is_randomized)`` for ``mac`` using cache -> builtin -> API."""
        normalized = normalize_mac(mac)
        if normalized is None:
            return None, False

        prefix = mac_prefix(normalized)
        if prefix == "021132":
            return "Synology VMM", False
        if prefix.startswith("0242"):
            return "Docker Container", False

        if is_randomized_mac(normalized):
            return "Private / Randomized MAC", True

        cached = db.get_oui_vendor(prefix)
        if cached is not None:
            return (cached or None), False

        builtin = BUILTIN_OUI_VENDORS.get(prefix)
        if builtin:
            return builtin, False

        if not online_enabled:
            return None, False

        async with self._oui_lock:
            cached_again = db.get_oui_vendor(prefix)
            if cached_again is not None:
                return (cached_again or None), False

            url = OUI_LOOKUP_URL.format(prefix=prefix)
            try:
                if self._http_client is not None:
                    resp = await self._http_client.get(url)
                else:
                    async with httpx.AsyncClient(timeout=3.0) as client:
                        resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    company = str(data.get("company") or "").strip() if data.get("found") else ""
                    db.set_oui_vendor(prefix, company)
                    await asyncio.sleep(0.25)
                    return (company or None), False
            except (httpx.HTTPError, ValueError) as exc:
                logger.debug("Online OUI lookup failed for %s: %s", prefix, exc)

        return None, False

    async def _get_ssdp_names(self, *, force: bool = False) -> dict[str, str]:
        now = time.monotonic()
        if (
            not force
            and self._ssdp_updated_at > 0
            and (now - self._ssdp_updated_at) < self.ssdp_ttl_seconds
        ):
            return dict(self._ssdp_cache)

        if self._ssdp_discoverer is not None:
            names = await self._ssdp_discoverer()
        elif self.arp_path.exists():
            names = await discover_ssdp_names(http_client=self._http_client)
        else:
            names = {}

        self._ssdp_cache = dict(names)
        self._ssdp_updated_at = now
        return dict(self._ssdp_cache)

    async def discover(
        self,
        db: GuardianDB,
        *,
        enable_lan_discovery: bool = True,
        enable_online_oui: bool = True,
        force_ssdp: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Return ``{ip: {mac, vendor, upnp_name, is_randomized_mac}}`` for LAN IPs."""
        if not enable_lan_discovery:
            return {}

        arp_map = read_arp_table(self.arp_path)
        ssdp_map = await self._get_ssdp_names(force=force_ssdp)

        all_ips = set(arp_map.keys()) | set(ssdp_map.keys())
        hints: dict[str, dict[str, Any]] = {}
        for ip in all_ips:
            mac = arp_map.get(ip)
            vendor: str | None = None
            randomized = False
            if mac:
                vendor, randomized = await self.resolve_vendor(
                    mac,
                    db,
                    online_enabled=enable_online_oui,
                )
            hints[ip] = {
                "mac": mac,
                "vendor": vendor,
                "upnp_name": ssdp_map.get(ip),
                "is_randomized_mac": randomized,
            }
        return hints

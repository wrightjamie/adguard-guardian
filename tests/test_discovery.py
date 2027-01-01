"""Tests for LAN discovery: ARP parsing, OUI vendor lookup, and SSDP parsing."""

from __future__ import annotations

from pathlib import Path

import httpx
import respx

from adguard_guardian.db import GuardianDB
from adguard_guardian.discovery import (
    LanDiscoveryService,
    is_private_lan_url,
    is_randomized_mac,
    normalize_mac,
    parse_ssdp_xml,
    read_arp_table,
)


def test_normalize_and_randomized_mac() -> None:
    assert normalize_mac("1a-a4-06-fc-a2-e6") == "1A:A4:06:FC:A2:E6"
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("ff:ff:ff:ff:ff:ff") is None
    assert normalize_mac("not-a-mac") is None

    assert is_randomized_mac("1A:A4:06:FC:A2:E6") is True
    assert is_randomized_mac("28:E6:A9:2C:F2:8C") is False


def test_read_arp_table_filters_incomplete_and_non_private(tmp_path: Path) -> None:
    arp = tmp_path / "arp"
    arp.write_text(
        "\n".join(
            [
                "IP address       HW type     Flags       HW address            Mask     Device",
                "192.168.0.106    0x1         0x2         28:e6:a9:2c:f2:8c     *        eth0",
                "192.168.0.199    0x1         0x0         00:00:00:00:00:00     *        eth0",
                "8.8.8.8          0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0",
            ]
        ),
        encoding="utf-8",
    )
    parsed = read_arp_table(arp)
    assert parsed == {"192.168.0.106": "28:E6:A9:2C:F2:8C"}
    assert read_arp_table(tmp_path / "missing_arp") == {}


def test_ssdp_xml_and_ssrf_guard() -> None:
    xml = "<root><device><friendlyName>Kitchen TV</friendlyName><modelName>QE65QN90D</modelName></device></root>"
    assert parse_ssdp_xml(xml) == "Kitchen TV (QE65QN90D)"

    dup_xml = "<root><device><friendlyName>DS920+ NAS</friendlyName><modelName>DS920+</modelName></device></root>"
    assert parse_ssdp_xml(dup_xml) == "DS920+ NAS"

    assert is_private_lan_url("http://192.168.0.106:9197/dmr") is True
    assert is_private_lan_url("http://127.0.0.1:8080/desc.xml") is False
    assert is_private_lan_url("http://169.254.169.254/latest/meta-data") is False
    assert is_private_lan_url("https://example.com/desc.xml") is False


@respx.mock
async def test_resolve_vendor_builtin_online_cache_and_randomized(tmp_path: Path) -> None:
    db = GuardianDB(tmp_path / "guardian.db")
    route = respx.get("https://api.maclookup.app/v2/macs/A8BBCC").mock(
        return_value=httpx.Response(200, json={"found": True, "company": "Acme IoT Ltd"})
    )

    async with httpx.AsyncClient() as client:
        svc = LanDiscoveryService(arp_path=tmp_path / "missing", http_client=client)

        # Built-in OUI hits without external call
        vendor1, rand1 = await svc.resolve_vendor("28:E6:A9:2C:F2:8C", db)
        assert vendor1 == "Samsung"
        assert rand1 is False
        assert route.call_count == 0

        # Synology VMM (locally administered bit set, but known prefix)
        vmm_vendor, vmm_rand = await svc.resolve_vendor("02:11:32:23:4C:77", db)
        assert vmm_vendor == "Synology VMM"
        assert vmm_rand is False

        # Docker bridge container MAC (02:42:*)
        docker_vendor, docker_rand = await svc.resolve_vendor("02:42:AC:12:00:02", db)
        assert docker_vendor == "Docker Container"
        assert docker_rand is False

        # Randomized MAC never calls external API
        rand_vendor, rand_flag = await svc.resolve_vendor("1A:A4:06:FC:A2:E6", db)
        assert rand_vendor == "Private / Randomized MAC"
        assert rand_flag is True
        assert route.call_count == 0

        # Unknown OUI calls API once and caches in SQLite
        v1, r1 = await svc.resolve_vendor("A8:BB:CC:11:22:33", db)
        v2, r2 = await svc.resolve_vendor("A8:BB:CC:44:55:66", db)
        assert v1 == "Acme IoT Ltd" and r1 is False
        assert v2 == "Acme IoT Ltd" and r2 is False
        assert route.call_count == 1


async def test_discovery_combines_arp_and_ssdp(tmp_path: Path) -> None:
    arp = tmp_path / "arp"
    arp.write_text(
        "IP address HW type Flags HW address Mask Device\n"
        "192.168.0.106 0x1 0x2 28:e6:a9:2c:f2:8c * eth0\n",
        encoding="utf-8",
    )
    db = GuardianDB(tmp_path / "guardian.db")

    async def fake_ssdp() -> dict[str, str]:
        return {"192.168.0.106": "Kitchen TV (QE65QN90D)"}

    svc = LanDiscoveryService(arp_path=arp, ssdp_discoverer=fake_ssdp)
    hints = await svc.discover(db, enable_online_oui=False)
    assert hints["192.168.0.106"] == {
        "mac": "28:E6:A9:2C:F2:8C",
        "vendor": "Samsung",
        "upnp_name": "Kitchen TV (QE65QN90D)",
        "is_randomized_mac": False,
    }

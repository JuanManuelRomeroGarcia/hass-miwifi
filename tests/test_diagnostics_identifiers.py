"""The diagnostics download must not identify the router or its clients."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.miwifi.diagnostics import async_get_config_entry_diagnostics

MODULE = "custom_components.miwifi.diagnostics"
SERIAL = "00000/TESTSERIAL1"
ROUTER_MAC = "00:00:00:00:00:01"
CLIENT_MAC = "00:00:00:00:00:02"
CLIENT_IP = "192.168.31.50"
PUBLIC_IP = "203.0.113.7"
IDENTIFIERS = (
    SERIAL, ROUTER_MAC, CLIENT_MAC, "000000000002", "00-00-00-00-00-02",
    CLIENT_IP, "192.168.31.1", PUBLIC_IP, "2001:db8:1::7",
    "Alex phone", "Our home router", "Our mesh",
)


def router():
    """Return an updater whose answers carry every identifier in several places."""
    return SimpleNamespace(
        data={
            "device_hw_version": SERIAL,
            "device_mac_address": ROUTER_MAC,
            "device_sw_version": "1.0.148",
            "device_name": "Our home router",
            "temperature": 51.0,
            "state": True,
            "firmware": {"title": "Xiaomi RA67 (Our home router)", "current_version": "1.0.148"},
            "nat_rules": {"ftype_1": [{"name": "Alex phone", "destip": CLIENT_IP, "srcport": 8443}]},
            "topo_graph": {"graph": {"name": "Our home router", "ssid": "Our mesh", "mac": ROUTER_MAC}},
        },
        devices={
            CLIENT_MAC: {
                "mac": CLIENT_MAC, "name": "Alex phone", "ip": CLIENT_IP,
                "router_mac": ROUTER_MAC, "entry_id": "entry-a",
                "updater_entry_id": "entry-b", "signal": 70, "internet_blocked": False,
            },
        },
        luci=SimpleNamespace(diagnostics={
            "xqsystem/init_info": {"content": {
                "id": SERIAL, "hardware": "RA67", "romversion": "1.0.148",
                "routername": "Our home router", "model": "xiaomi.router.ra67"}},
            "misystem/status": {"content": {
                "hardware": {"sn": SERIAL, "mac": ROUTER_MAC, "platform": "RA67"},
                "dev": [{"mac": "000000000002", "devname": "Alex phone"}]}},
            "misystem/devicelist": {"content": {"list": [{
                "mac": "00-00-00-00-00-02", "oname": "Alex phone", "name": "Alex phone",
                "ip": [{"ip": CLIENT_IP, "active": 1}], "parent": ROUTER_MAC}]}},
            "xqnetwork/wan_info": {"content": {"info": {
                "gateWay": PUBLIC_IP, "dnsAddrs": PUBLIC_IP, "ip6addr": ["2001:db8:1::7"],
                "details": {"username": "", "password": "synthetic-secret"}}}},
            # A firmware message may repeat the serial under any key.
            "misystem/other": {"message": f"unit {SERIAL} not ready", "content": {}},
        }),
    )


async def download(updater, cpe=False):
    entry = SimpleNamespace(entry_id="entry-a", as_dict=lambda: {
        "entry_id": "entry-a", "title": "Our home router", "unique_id": "192.168.31.1",
        "data": {"ip_address": "192.168.31.1", "password": "router-secret", "timeout": 20},
    })
    with (
        patch(f"{MODULE}.async_get_updater", return_value=updater),
        patch(f"{MODULE}._is_cb0401v2", return_value=cpe),
        patch(f"{MODULE}.is_cb0401v2", return_value=cpe),
        patch(f"{MODULE}.async_get_integrations", return_value={}),
        patch(f"{MODULE}.build_mesh_support", return_value={"nodes": [{"mac": "mac_0123456789abcdef"}]}),
        patch(f"{MODULE}.async_get_integration", new=AsyncMock(return_value=SimpleNamespace(version="1.2.3"))),
    ):
        return await async_get_config_entry_diagnostics(None, entry)


@pytest.mark.parametrize("cpe", [False, True])
@pytest.mark.parametrize("identifier", IDENTIFIERS)
async def test_no_identifier_is_exported(identifier, cpe):
    result = json.dumps(await download(router(), cpe))
    assert identifier.lower() not in result.lower()


async def test_serial_is_redacted_rather_than_aliased():
    """The default root password of older models derives from the serial."""
    result = await download(router())
    assert result["data"]["device_hw_version"] == "**REDACTED**"
    assert result["requests"]["misystem/status"]["content"]["hardware"]["sn"] == "**REDACTED**"
    assert result["requests"]["xqsystem/init_info"]["content"]["id"] == "**REDACTED**"
    assert result["requests"]["misystem/other"]["message"] == "unit REDACTED not ready"


async def test_aliases_keep_the_relationships():
    result = await download(router())
    (key, client), = result["devices"].items()
    row = result["requests"]["misystem/devicelist"]["content"]["list"][0]
    status = result["requests"]["misystem/status"]["content"]
    assert key == client["mac"] == row["mac"] == status["dev"][0]["mac"]
    assert client["router_mac"] == row["parent"] == status["hardware"]["mac"]
    assert client["router_mac"] == result["data"]["device_mac_address"] != client["mac"]
    assert client["name"] == row["name"] == status["dev"][0]["devname"]
    rule = result["data"]["nat_rules"]["ftype_1"][0]
    assert client["ip"] == row["ip"][0]["ip"] == rule["destip"]


async def test_debugging_fields_are_unchanged():
    result = await download(router())
    (client,) = result["devices"].values()
    assert (client["entry_id"], client["updater_entry_id"]) == ("entry-a", "entry-b")
    assert (client["signal"], client["internet_blocked"]) == (70, False)
    assert result["config_entry"]["entry_id"] == "entry-a"
    assert result["config_entry"]["data"]["timeout"] == 20
    assert result["data"]["device_sw_version"] == "1.0.148"
    assert result["data"]["firmware"]["current_version"] == "1.0.148"
    assert result["data"]["temperature"] == 51.0
    assert result["data"]["state"] is True
    assert result["data"]["nat_rules"]["ftype_1"][0]["srcport"] == 8443
    info = result["requests"]["xqsystem/init_info"]["content"]
    assert (info["hardware"], info["romversion"], info["model"]) == ("RA67", "1.0.148", "xiaomi.router.ra67")
    assert result["mesh_support"]["nodes"] == [{"mac": "mac_0123456789abcdef"}]


async def test_credential_markers_and_empty_values_are_kept():
    result = await download(router())
    details = result["requests"]["xqnetwork/wan_info"]["content"]["info"]["details"]
    assert details == {"username": "", "password": "**REDACTED**"}
    assert result["config_entry"]["data"]["password"] == "**REDACTED**"
    assert result["data"]["topo_graph"]["graph"]["ssid"] == "**REDACTED**"


async def test_the_updater_is_not_modified():
    updater = router()
    before = copy.deepcopy((updater.data, updater.devices, updater.luci.diagnostics))
    await download(updater)
    assert (updater.data, updater.devices, updater.luci.diagnostics) == before

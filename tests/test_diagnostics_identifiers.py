"""The diagnostics download must not identify the router or its clients."""

from __future__ import annotations

import asyncio
import copy
import json
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.miwifi.diagnostics import (
    _build_download as build_download,
    async_get_config_entry_diagnostics,
)

MODULE = "custom_components.miwifi.diagnostics"
HASS = SimpleNamespace(async_add_executor_job=asyncio.to_thread)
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


async def download(updater, cpe=False, mesh=None):
    mesh = mesh or {"nodes": [{"mac": "mac_0123456789abcdef"}]}
    entry = SimpleNamespace(entry_id="entry-a", as_dict=lambda: {
        "entry_id": "entry-a", "title": "Our home router", "unique_id": "192.168.31.1",
        "data": {"ip_address": "192.168.31.1", "password": "router-secret", "timeout": 20},
    })
    with (
        patch(f"{MODULE}.async_get_updater", return_value=updater),
        patch(f"{MODULE}._is_cb0401v2", return_value=cpe),
        patch(f"{MODULE}.is_cb0401v2", return_value=cpe),
        patch(f"{MODULE}.async_get_integrations", return_value={}),
        patch(f"{MODULE}.build_mesh_support", return_value=mesh),
        patch(f"{MODULE}.async_get_integration", new=AsyncMock(return_value=SimpleNamespace(version="1.2.3"))),
    ):
        return await async_get_config_entry_diagnostics(HASS, entry)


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


@pytest.mark.parametrize("cpe", [False, True])
@pytest.mark.parametrize("key", ["username", "user_name", "userName"])
async def test_a_user_name_is_removed_wherever_it_is_repeated(key, cpe):
    updater = router()
    requests = updater.luci.diagnostics
    requests["xqnetwork/wan_info"]["content"]["info"]["details"] = {
        key: "synthetic+user@isp.example", "password": "synthetic-secret", "mtu": 1480,
    }
    requests["misystem/other"] = {
        "message": "login of synthetic+user@isp.example failed",
        "request": f"http://router.example/dial?{key}=synthetic%2Buser%40isp.example&retry=3",
        # Not the value above: only the name of the parameter tells what it is.
        "redirect": f"http://router.example/dial?{key}=another-user&retry=3",
        "retries": 3,
    }

    result = await download(updater, cpe)

    exported = json.dumps(result)
    assert "synthetic" not in exported
    assert "another-user" not in exported
    details = result["requests"]["xqnetwork/wan_info"]["content"]["info"]["details"]
    assert details == {key: "**REDACTED**", "password": "**REDACTED**", "mtu": 1480}
    other = result["requests"]["misystem/other"]
    assert other["message"] == "login of REDACTED failed"
    assert other["request"].endswith(f"/dial?{key}=REDACTED&retry=3")
    assert other["redirect"].endswith(f"/dial?{key}=REDACTED&retry=3")
    assert other["retries"] == 3
    assert result["data"]["temperature"] == 51.0
    assert result["data"]["nat_rules"]["ftype_1"][0]["srcport"] == 8443


async def test_a_user_name_is_removed_from_the_mesh_section():
    updater = router()
    details = updater.luci.diagnostics["xqnetwork/wan_info"]["content"]["info"]["details"]
    details["username"] = "synthetic-user"
    mesh = {
        "note": "login of synthetic-user failed",
        "url": "http://router.example/dial?user_name=another-user&retry=3",
        "nodes": 2,
    }
    result = await download(updater, mesh=mesh)
    assert result["mesh_support"]["note"] == "login of REDACTED failed"
    assert result["mesh_support"]["url"].endswith("/dial?user_name=REDACTED&retry=3")
    assert result["mesh_support"]["nodes"] == 2


async def test_the_updater_is_not_modified():
    updater = router()
    before = copy.deepcopy((updater.data, updater.devices, updater.luci.diagnostics))
    await download(updater)
    assert (updater.data, updater.devices, updater.luci.diagnostics) == before


def large_router(clients=500, answers=13):
    """Return an updater whose download is a few megabytes."""
    updater = router()
    rows = [
        {
            "mac": f"00:00:00:01:{index >> 8:02X}:{index & 255:02X}",
            "name": f"client {index}", "oname": f"client {index}",
            "ip": [{"ip": f"192.168.{100 + (index >> 8)}.{index & 255}", "active": 1}],
            "parent": ROUTER_MAC, "statistics": {"downspeed": str(index), "online": "1"},
        }
        for index in range(clients)
    ]
    updater.devices = {
        row["mac"]: {"mac": row["mac"], "name": row["name"], "ip": row["ip"][0]["ip"],
                     "router_mac": ROUTER_MAC, "entry_id": "entry-a", "signal": index % 100}
        for index, row in enumerate(rows)
    }
    updater.luci.diagnostics = {
        f"misystem/list_{number}": {"content": {"list": copy.deepcopy(rows)}} for number in range(answers)
    }
    updater.data["devices"] = clients
    return updater


async def test_a_large_download_keeps_aliases_and_counters():
    updater = large_router()
    result = await download(updater)
    devices = list(result["devices"].values())
    assert result["data"]["devices"] == len(devices) == 500
    assert len({client["mac"] for client in devices}) == 500
    assert len({client["name"] for client in devices}) == 500
    assert len({client["ip"] for client in devices}) == 500
    assert [client["signal"] for client in devices] == [index % 100 for index in range(500)]
    assert len(result["requests"]) == 13
    for answer in result["requests"].values():
        rows = answer["content"]["list"]
        assert [row["mac"] for row in rows] == [client["mac"] for client in devices]
        assert [row["name"] for row in rows] == [client["name"] for client in devices]
        assert [row["ip"][0]["ip"] for row in rows] == [client["ip"] for client in devices]
        assert [row["statistics"]["downspeed"] for row in rows] == [str(index) for index in range(500)]
    exported = json.dumps(result)
    assert "00:00:00:01:" not in exported
    assert '"client ' not in exported


async def test_the_redaction_does_not_run_in_the_event_loop():
    threads = []

    def build(*args):
        threads.append(threading.current_thread())
        return build_download(*args)

    with patch(f"{MODULE}._build_download", side_effect=build):
        result = await download(router())
    assert result["data"]["temperature"] == 51.0
    assert len(threads) == 1
    assert threads[0] is not threading.current_thread()


async def test_a_poll_during_the_download_does_not_change_it():
    """The updater goes on in the event loop while the executor works."""
    updater = router()
    expected = await download(updater)

    def build(*args):
        updater.data["nat_rules"]["ftype_1"].clear()
        updater.data["temperature"] = 99.0
        updater.devices.clear()
        updater.luci.diagnostics["misystem/status"]["content"]["dev"].clear()
        return build_download(*args)

    with patch(f"{MODULE}._build_download", side_effect=build):
        assert await download(updater) == expected

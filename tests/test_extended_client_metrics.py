"""Extended metrics must not change the authoritative client census or routing."""
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.const import ATTR_TRACKER_IS_RESTORED, DOMAIN, UPDATER
from custom_components.miwifi.enum import Connection, Mode, Model
from custom_components.miwifi.exceptions import LuciConnectionError, LuciError, LuciRequestError
from custom_components.miwifi.helper import map_signal_quality
from custom_components.miwifi.luci import LuciClient
from custom_components.miwifi.sensor import MIWIFI_DEVICE_SENSORS, MiWifiDeviceAttributeSensor
from custom_components.miwifi.updater import LuciUpdater, _read_local_arp_ips

MAC = "02:00:00:00:00:41"
NODE = "02:00:00:00:00:02"
ROW = {"mac": MAC, "name": "Test client", "online": 1, "type": 5,
       "parent": "", "ip": [{"ip": "192.0.2.41", "active": 1, "online": "100", "upspeed": "12"}]}
DETAIL = {"mac": MAC.lower(), "online": 1, "parent": "", "ip": "192.0.2.41",
          "signal": "-43", "wifiprotocol": "Wi-Fi 6(802.11ax)",
          "nego_tx_rate": "2401Mbps", "nego_rx_rate": "2161Mbps"}


def make_updater(hass, ip="192.0.2.1", mac="02:00:00:00:00:01"):
    entry = MockConfigEntry(domain=DOMAIN, data={"ip_address": ip})
    entry.add_to_hass(hass)
    updater = LuciUpdater(hass, ip, "synthetic", entry_id=entry.entry_id)
    updater.update_interval = None
    updater.data = {"state": True, "mode": Mode.DEFAULT, "device_mac_address": mac,
                    "model": Model.RC01, "features": {"wifi": {"iot_dev": "1"}}}
    updater._signals = {MAC: 82}
    updater._is_first_update = True
    updater._mass_update_device = Mock(return_value=False)

    async def record(row, **kwargs):
        updater.devices[row["mac"]] = updater._build_device(row)
    updater.add_device = AsyncMock(side_effect=record)
    return updater


async def census(updater, rows, payload, integrations):
    reader = AsyncMock(side_effect=payload) if isinstance(payload, BaseException) or callable(payload) else AsyncMock(return_value=payload)
    updater.luci = SimpleNamespace(device_list=AsyncMock(return_value={"code": 0, "list": deepcopy(rows)}), client_details=reader)
    with (
        patch("custom_components.miwifi.updater.async_get_integrations", return_value=integrations),
        patch("custom_components.miwifi.updater.asyncio.sleep", AsyncMock()),
        patch("custom_components.miwifi.updater.get_mac_replacement", return_value=Mock(async_candidates=AsyncMock(return_value=set()))),
        patch("custom_components.miwifi.updater.async_retire_macs", AsyncMock()),
    ):
        await updater._async_prepare_device_list(updater.data)
    return reader


async def test_live_metrics_are_enrichment_not_a_second_census(hass):
    updater = make_updater(hass)
    extra = {**DETAIL, "mac": "02:00:00:00:00:99", "online": 1}
    await census(updater, [ROW], {"devices": [DETAIL, extra]}, {updater.ip: {UPDATER: updater}})
    assert set(updater.devices) == {MAC}
    device = updater.devices[MAC]
    assert device["signal"] == -43
    assert device["signal_unit"] == "dBm"
    assert device["wifi_protocol"] == "Wi-Fi 6(802.11ax)"
    assert (device["link_tx_rate"], device["link_rx_rate"]) == (2401, 2161)
    assert device["connection"] == Connection.WIFI_5_0_GAME
    assert device["up_speed"] == 12  # PHY rate must not replace traffic speed.
    assert device["online"] == "0:01:40"


async def test_main_forwards_metrics_to_leaf_without_importing_extra_clients(hass):
    main = make_updater(hass)
    leaf = make_updater(hass, "192.0.2.2", NODE)
    rows = [{**ROW, "parent": NODE}]
    integrations = {main.ip: {UPDATER: main}, leaf.ip: {UPDATER: leaf}}
    await census(main, rows, {"devices": [{**DETAIL, "parent": NODE}]}, integrations)
    assert not main.devices
    assert leaf.devices[MAC]["signal"] == -43
    assert leaf.devices[MAC]["link_rx_rate"] == 2161
    assert leaf.devices[MAC]["router_mac"] == NODE


def test_local_arp_requires_a_unique_neighbor_on_the_routers_interface():
    client = "02:00:00:00:00:AB"
    ambiguous = "02:00:00:00:00:AC"
    missing = "02:00:00:00:00:AD"
    table = """IP address HW type Flags HW address Mask Device
192.0.2.1 0x1 0x2 02:00:00:00:00:01 * eth0
192.0.2.43 0x1 0x2 02:00:00:00:00:ab * eth0
192.0.2.44 0x1 0x2 02:00:00:00:00:ac * eth0
192.0.2.45 0x1 0x2 02:00:00:00:00:ac * eth0
192.0.2.46 0x1 0x0 02:00:00:00:00:ad * eth0
192.0.2.47 0x1 0xa 02:00:00:00:00:ad * eth0
192.0.2.48 0x1 0x2 02:00:00:00:00:ad * eth1
"""
    with patch("custom_components.miwifi.updater.Path.read_text", return_value=table):
        assert _read_local_arp_ips("192.0.2.1", {client, ambiguous, missing}) == {
            client: "192.0.2.43",
        }
        assert _read_local_arp_ips("192.0.2.2", {client}) == {}
    with patch("custom_components.miwifi.updater.Path.read_text", side_effect=FileNotFoundError):
        assert _read_local_arp_ips("192.0.2.1", {client}) == {}


@pytest.mark.parametrize("wifi_response_code", [0, 1])
async def test_wifi_associations_fill_only_missing_clients(hass, monkeypatch, wifi_response_code):
    main = make_updater(hass)
    main._is_first_update = False
    main.add_device = LuciUpdater.add_device.__get__(main)
    leaf = make_updater(hass, "192.0.2.2", NODE)
    radio_only = "02:00:00:00:00:AB"
    ip_on_leaf = "02:00:00:00:00:AC"
    mesh_node = "02:00:00:00:00:AD"
    arp_ips = {radio_only: "192.0.2.43"}
    monkeypatch.setattr(
        "custom_components.miwifi.updater._read_local_arp_ips",
        lambda router_ip, macs: {mac: arp_ips[mac] for mac in macs if mac in arp_ips},
    )
    leaf.devices[ip_on_leaf] = {"ip": "192.0.2.42"}
    leaf.devices[radio_only] = {ATTR_TRACKER_IS_RESTORED: True}
    main.luci = SimpleNamespace(
        wifi_connect_devices=AsyncMock(return_value={
            "code": wifi_response_code,
            "list": [
                {"mac": mac.lower(), "wifiIndex": 1, "signal": 82}
                for mac in (MAC, radio_only, ip_on_leaf, mesh_node, "invalid")
            ],
        }),
        macfilter_info=AsyncMock(return_value={}),
    )
    await main._async_prepare_devices(main.data)
    rows = [ROW, {"mac": mesh_node, "isap": 1, "ip": []}]
    integrations = {main.ip: {UPDATER: main}, leaf.ip: {UPDATER: leaf}}
    await census(main, rows, {"devices": [DETAIL]}, integrations)

    assert leaf.devices[ip_on_leaf]["ip"] == "192.0.2.42"
    assert main.devices[MAC]["ip"] == "192.0.2.41"
    assert main.devices[MAC]["up_speed"] == 12
    if wifi_response_code != 0:
        assert set(main.devices) == {MAC}
        assert radio_only in leaf.devices
        return

    assert set(main.devices) == {MAC, radio_only}
    assert radio_only not in leaf.devices
    client = main.devices[radio_only]
    assert client["signal"] == 82
    assert client["connection"] == Connection.WIFI_2_4
    assert client["ip"] == "192.0.2.43"
    assert client["up_speed"] is None
    assert client["down_speed"] is None

    # A missing or conflicting neighbor clears the address, but not the client.
    with_secondary_ip = {**ROW, "ip": [*ROW["ip"], {"ip": "192.0.2.44", "active": 1}]}
    ap = {"mac": mesh_node, "isap": 1, "ip": [{"ip": "192.0.2.45", "active": 1}]}
    for rejected_ip in (main.ip, "192.0.2.41", "192.0.2.44", "192.0.2.45", None):
        arp_ips[radio_only] = rejected_ip
        main.luci.wifi_connect_devices = AsyncMock(return_value={
            "code": 0, "list": [{"mac": radio_only, "wifiIndex": 1, "signal": 82}],
        })
        main.luci.macfilter_info = AsyncMock(return_value={})
        await main._async_prepare_devices(main.data)
        await census(main, [with_secondary_ip, ap], {"devices": [DETAIL]}, integrations)
        assert main.devices[radio_only]["ip"] is None
        assert main.devices[radio_only]["signal"] == 82

    # When the next IP census reports the client, the same row gains real data.
    address = {**ROW, "mac": radio_only}
    await census(main, [ROW, address], {"devices": [DETAIL]}, integrations)
    assert set(main.devices) == {MAC, radio_only}
    assert main.devices[radio_only]["ip"] == "192.0.2.41"
    assert main.devices[radio_only]["up_speed"] == 12

    # A subsequent radio-only sighting revalidates a restored row.
    arp_ips[radio_only] = "192.0.2.43"
    main.devices[radio_only][ATTR_TRACKER_IS_RESTORED] = True
    main.luci.wifi_connect_devices = AsyncMock(return_value={
        "code": 0, "list": [{"mac": radio_only, "wifiIndex": 2, "signal": 75}],
    })
    main.luci.macfilter_info = AsyncMock(return_value={})
    await main._async_prepare_devices(main.data)
    await census(main, [ROW], {"devices": [DETAIL]}, integrations)
    client = main.devices[radio_only]
    assert ATTR_TRACKER_IS_RESTORED not in client
    assert client["signal"] == 75
    assert client["connection"] == Connection.WIFI_5_0
    assert client["ip"] == "192.0.2.41"
    assert client["up_speed"] == 12


async def test_restoring_a_client_drops_its_unverified_arp_address(hass):
    updater = make_updater(hass)
    updater._async_load_devices = AsyncMock(return_value={
        MAC: {
            "mac": MAC, "entry_id": updater._entry_id,
            "ip": "192.0.2.43", "_arp_ip": "192.0.2.43",
        },
    })
    await updater._async_prepare_device_restore(updater.data)
    assert updater.devices[MAC][ATTR_TRACKER_IS_RESTORED]
    assert updater.devices[MAC]["ip"] is None


@pytest.mark.parametrize("payload", [
    {"devices": [{**DETAIL, "online": 0}]},
    {"devices": [{**DETAIL, "parent": NODE}]},
    {"devices": [{**DETAIL, "ip": "192.0.2.99"}]},
    {"devices": []}, {"code": 0}, {"code": 1, "devices": [DETAIL]},
    LuciConnectionError("synthetic timeout"), LuciError("synthetic unsupported"),
])
async def test_missing_failed_offline_or_roaming_metrics_keep_legacy_census(hass, payload):
    updater = make_updater(hass)
    updater.devices[MAC] = {"wifi_protocol": "old", "link_tx_rate": 9999, "signal": -20}
    reader = await census(updater, [ROW], payload, {updater.ip: {UPDATER: updater}})
    device = updater.devices[MAC]
    assert device["signal"] == 82
    assert device["signal_unit"] == "%"
    assert device["wifi_protocol"] is None
    assert device["link_tx_rate"] is None
    assert device["ip"] == "192.0.2.41"
    if isinstance(payload, BaseException) or "devices" not in payload or payload.get("code", 0) != 0:
        # No repeated unsupported/timeout requests on the immediately next scan.
        with patch("custom_components.miwifi.updater.async_get_integrations", return_value={}):
            updater.luci.device_list.return_value = {"list": []}
            updater._client_details_retry_at += 1
            with patch("custom_components.miwifi.updater.get_mac_replacement", return_value=Mock(async_candidates=AsyncMock(return_value=set()))), patch("custom_components.miwifi.updater.async_retire_macs", AsyncMock()):
                await updater._async_prepare_device_list({})
        reader.assert_awaited_once()


@pytest.mark.parametrize("signal,rate", [("", ""), ("invalid", "badMbps"), ("82", "nanMbps"), ("-200", "-1Mbps")])
async def test_invalid_extended_numbers_do_not_become_zero(hass, signal, rate):
    updater = make_updater(hass)
    await census(updater, [ROW], {"devices": [{**DETAIL, "signal": signal, "nego_tx_rate": rate}]}, {})
    assert updater.devices[MAC]["signal"] == 82
    assert updater.devices[MAC]["link_tx_rate"] is None


@pytest.mark.parametrize("rssi,label", [(-43, "very_strong"), (-54, "strong"), (-67, "fair"), (-77, "weak"), (-90, "weak")])
def test_rssi_quality_has_its_own_scale(rssi, label):
    assert map_signal_quality(rssi, "dBm") == label
    assert map_signal_quality(82) == "very_strong"


async def test_api_uses_distinct_path_and_bounded_timeout():
    client = LuciClient(Mock(), ip="192.0.2.1", password="synthetic")
    client.get = AsyncMock(return_value={"devices": []})
    await client.client_details()
    client.get.assert_awaited_once_with("misystem/device_list", timeout=5.0)


NOT_FOUND_PAGE = b"<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


def router_answering(answer):
    """A logged-in LuciClient whose router answers every GET with `answer`."""
    client = LuciClient(Mock(), ip="192.0.2.1", password="synthetic")
    client._token = "synthetic"
    client._url = "http://192.0.2.1/cgi-bin/luci"
    reply = AsyncMock(side_effect=answer) if isinstance(answer, BaseException) else AsyncMock(return_value=answer)
    client._client = SimpleNamespace(get=reply)
    return client


@pytest.mark.parametrize(("method", "answer", "error"), [
    # A firmware without misystem/device_list answers HTTP 404 with a page.
    ("client_details", httpx.Response(404, content=NOT_FOUND_PAGE), LuciRequestError),
    ("client_details", httpx.Response(404), LuciRequestError),
    ("client_details", httpx.Response(200, content=b"<html><body>synthetic</body></html>"), LuciRequestError),
    ("client_details", httpx.Response(500, content=b"Internal Server Error"), LuciRequestError),
    ("client_details", httpx.ConnectError("synthetic"), LuciConnectionError),
    ("client_details", httpx.ReadTimeout("synthetic"), LuciConnectionError),
    # Other endpoints keep reporting a page as a connection error.
    ("device_list", httpx.Response(404, content=NOT_FOUND_PAGE), LuciConnectionError),
], ids=["404_page", "404_empty", "200_page", "500_page", "connect_error", "timeout", "devicelist_404_page"])
async def test_client_details_answer_without_json_is_unsupported_not_a_network_failure(method, answer, error):
    with pytest.raises(error):
        await getattr(router_answering(answer), method)()


@pytest.mark.parametrize(("answer", "back_off"), [
    (httpx.Response(404, content=NOT_FOUND_PAGE), 3600),
    (httpx.ConnectError("synthetic"), 60),
    (httpx.ReadTimeout("synthetic"), 60),
], ids=["404_page", "connect_error", "timeout"])
async def test_missing_route_is_asked_again_after_an_hour_a_network_failure_after_a_minute(hass, answer, back_off):
    updater = make_updater(hass)
    router = router_answering(answer)
    for elapsed, requests in ((0, 1), (back_off - 1, 1), (back_off, 2)):
        with patch("custom_components.miwifi.updater.monotonic", return_value=1000.0 + elapsed):
            await census(updater, [ROW], router.client_details, {updater.ip: {UPDATER: updater}})
        assert router._client.get.await_count == requests, f"after {elapsed} s"
        assert updater.devices[MAC]["signal"] == 82
        assert updater.devices[MAC]["wifi_protocol"] is None


async def test_force_load_parent_can_clear_obsolete_metrics(hass):
    leaf = make_updater(hass, "192.0.2.2", NODE)
    leaf.is_force_load = True
    leaf.data["mode"] = Mode.REPEATER
    leaf._signals.clear()
    leaf.devices[MAC] = {"signal": -43, "signal_unit": "dBm",
                         "wifi_protocol": "Wi-Fi 6(802.11ax)", "link_tx_rate": 2401}
    row = {**ROW, "entry_id": leaf._entry_id, "_miwifi_details": {}}
    with (
        patch("custom_components.miwifi.updater.get_purged_clients", return_value=Mock(async_blocked=AsyncMock(return_value=False))),
        patch("custom_components.miwifi.updater.async_get_integrations", return_value={leaf.ip: {UPDATER: leaf}}),
    ):
        await LuciUpdater.add_device(leaf, row, is_from_parent=True)
    for key in ("signal", "signal_unit", "wifi_protocol", "link_tx_rate", "link_rx_rate"):
        assert leaf.devices[MAC][key] is None
        assert hass.data[DOMAIN]["devices_cache"][MAC][key] is None


async def test_lan_client_cannot_retain_wifi_metrics_even_with_stale_api_fields(hass):
    updater = make_updater(hass)
    updater.devices[MAC] = {"signal": -43, "signal_unit": "dBm", "wifi_protocol": "Wi-Fi 6(802.11ax)", "link_tx_rate": 2401}
    row = {**ROW, "type": 0, "entry_id": updater._entry_id, "_miwifi_details": DETAIL}
    device = updater._build_device(row)
    assert device["connection"] == Connection.LAN
    assert device["up_speed"] == 12
    for key in ("signal", "signal_unit", "signal_source", "wifi_protocol", "link_tx_rate", "link_rx_rate"):
        assert device[key] is None


@pytest.mark.parametrize("key,value", [("signal", -43), ("signal_quality", "very_strong"), ("wifi_protocol", "Wi-Fi 6(802.11ax)"), ("link_tx_rate", 2401), ("link_rx_rate", 2161)])
async def test_existing_and_new_ha_sensors_read_extended_values(hass, key, value):
    updater = make_updater(hass)
    row = {**ROW, "entry_id": updater._entry_id, "_miwifi_details": DETAIL}
    device = updater._build_device(row)
    updater.devices[MAC] = device
    description = next(d for d in MIWIFI_DEVICE_SENSORS if d.key == key)
    sensor = MiWifiDeviceAttributeSensor(updater, device, description)
    sensor.hass = hass
    assert sensor.native_value == value

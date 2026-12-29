"""Model and role isolation, telemetry semantics and panel access control."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
import pytest

from homeassistant.components import websocket_api
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi import ws_api
from custom_components.miwifi.const import DOMAIN, UPDATER
from custom_components.miwifi.enum import Mode, Model
from custom_components.miwifi.router_panel import async_panel_reads, panel_metrics
from custom_components.miwifi.sensor import MiWifiTopologyGraphSensor
from tests.test_force_load_client_refresh import LEAF_IP, LEAF_MAC, MAIN_IP, MAIN_MAC, nodes


def router(model, main=False, firmware=None):
    return SimpleNamespace(ip="192.0.2.1", data={"model": model, "device_sw_version": firmware or {"rc01": "1.1.56", "rc06": "1.1.38"}.get(model),
        "topo_graph": {"graph": {"is_main": main}}},
        luci=SimpleNamespace(get=AsyncMock(return_value={"code": 0})))


def test_wifi_unification_metadata_is_per_router_and_does_not_mutate_graph():
    main, leaf = router("rc01", True), router("rc06")
    main.entry_id, leaf.entry_id = "main", "leaf"
    main.data["dual_band"], leaf.data["dual_band"] = True, False
    main_sensor, leaf_sensor = MiWifiTopologyGraphSensor(main), MiWifiTopologyGraphSensor(leaf)
    assert main_sensor.extra_state_attributes["wifi_unified"] is True
    assert leaf_sensor.extra_state_attributes["wifi_unified"] is False
    assert main_sensor.extra_state_attributes["dedicated_iot_wifi"] is True
    assert leaf_sensor.extra_state_attributes["dedicated_iot_wifi"] is True
    assert "wifi_unified" not in main.data["topo_graph"]
    del leaf.data["dual_band"]
    assert "wifi_unified" not in leaf_sensor.extra_state_attributes


@pytest.mark.parametrize("role", [Mode.DEFAULT, Mode.MESH_LEAF, Mode.MESH_NODE],
                         ids=["rc01", "rc06-local", "rc06-listed-by-main"])
async def test_profile_survives_updater_topology_refresh(hass, nodes, role):
    main = role is Mode.DEFAULT
    root = nodes(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
    leaf = nodes(LEAF_IP, LEAF_MAC, Mode.DEFAULT)
    updater = root if main else leaf
    model, firmware = ("rc01", "1.1.56") if main else ("rc06", "1.1.38")
    updater.luci.init_info = AsyncMock(return_value={
        "hardware": model.upper(), "model": f"xiaomi.router.{model}",
        "romversion": firmware, "countrycode": "CN",
    })
    await updater._async_prepare_init(updater.data)
    assert updater.data["model"] is Model(model)
    assert updater.data["device_sw_version"] == f"{firmware} (CN)"
    root.luci.topo_graph = AsyncMock(return_value={"show": 1, "code": 0, "graph": {
        "mode": 0, "leafs": [{"ip": LEAF_IP, "mac": LEAF_MAC, "mode": 1}],
    }})
    leaf_graph = {"mode": 8} if role is Mode.MESH_LEAF else {}
    leaf.luci.topo_graph = AsyncMock(return_value={"show": 0, "code": 0, "graph": leaf_graph})
    updater.data["dual_band"] = main
    with patch("custom_components.miwifi.frontend.async_load_manual_main_mac", return_value=None):
        await root._async_prepare_topo()
        if not main:
            await leaf._async_prepare_topo()
            await leaf._async_prepare_mode(leaf.data)
            assert leaf.data["mode"] is role
        graph = updater.data["topo_graph"]["graph"]
        assert graph["is_main_auto"] is main
        if main:
            assert graph["is_main"] is True
        else:
            assert "is_main" not in graph
        sensor = MiWifiTopologyGraphSensor(updater)
        attrs = sensor.extra_state_attributes
        caps = attrs["router_capabilities"]
        assert caps["model"] == model
        assert caps["iot_read"] is main
        assert caps["router_specific"] and caps["unified_wifi"]
        eid = "sensor.miwifi_topology" if main else "sensor.topologia_miwifi_2"
        hass.states.async_set(eid, sensor.native_value, attrs)
        updater.data["dual_band"] = not main
        await updater._async_prepare_topo()
        refreshed = hass.states.get(eid).attributes
        assert refreshed["router_capabilities"] == caps
        assert refreshed["wifi_unified"] is not main
        assert refreshed["dedicated_iot_wifi"] is True
        assert "router_capabilities" not in updater.data["topo_graph"]
        updater.data["device_sw_version"] = f"{firmware}0 (CN)"
        await updater._async_prepare_topo()
        rejected = hass.states.get(eid).attributes
        assert "router_capabilities" not in rejected
        assert "wifi_unified" not in rejected


@pytest.mark.parametrize("mode,graph,extra", [
    (Mode.DEFAULT, {"is_main_auto": False}, {}),
    (Mode.ACCESS_POINT, {"is_main_auto": False}, {}),
    (Mode.MESH_LEAF, {}, {}),
    (Mode.MESH_LEAF, {"is_main_auto": True}, {}),
    (Mode.MESH_LEAF, {"is_main_auto": False, "is_main": True}, {}),
    (Mode.MESH_LEAF, {"is_main_auto": False, "is_main": None}, {}),
    (Mode.MESH_LEAF, {"is_main_auto": False}, {"_reason": "fetch_failed"}),
    (Mode.MESH_LEAF, {"is_main_auto": False}, {"code": 1}),
])
async def test_unverified_leaf_does_not_publish_or_query(mode, graph, extra):
    leaf = router("rc06")
    leaf.entry_id = "leaf"
    leaf.data.update(mode=mode, topo_graph={"graph": graph, **extra})
    assert "router_capabilities" not in MiWifiTopologyGraphSensor(leaf).extra_state_attributes
    assert await async_panel_reads([leaf]) == []
    leaf.luci.get.assert_not_awaited()


def test_dedicated_iot_is_independent_of_the_optional_iot_management_panel():
    updater = router("rb01")
    updater.entry_id = "leaf"
    sensor = MiWifiTopologyGraphSensor(updater)
    assert sensor.extra_state_attributes["dedicated_iot_wifi"] is False
    updater.data["features"] = {"wifi": {"iot_dev": "1"}}
    assert sensor.extra_state_attributes["dedicated_iot_wifi"] is True
    assert "router_capabilities" not in sensor.extra_state_attributes


async def test_panel_queries_only_reviewed_models_and_role_specific_reads():
    main, leaf, other = router("rc01", True), router("rc06"), router("rd08", True)
    rows = await async_panel_reads([main, leaf, other])
    assert [row["model"] for row in rows] == ["rc01", "rc06"]
    other.luci.get.assert_not_awaited()
    main_paths = {call.args[0] for call in main.luci.get.await_args_list}
    leaf_paths = {call.args[0] for call in leaf.luci.get.await_args_list}
    assert main_paths == {"misystem/get_ps_map", "misystem/get_temp_control",
        "xqnetwork/get_multiwan_basic_info", "misystem/get_mesh_bh_mode",
        "xqnetwork/get_wps_info", "xqnetwork/get_nfc_info"}
    assert leaf_paths == {"misystem/get_ps_map", "misystem/get_mesh_bh_mode",
        "xqnetwork/get_aimesh_config", "xqnetwork/get_wps_info", "xqnetwork/get_nfc_info"}


def test_metric_projection_preserves_zero_and_false_without_exposing_configuration():
    def read(key, payload, outcome="ok"):
        return {"id": key, "response": payload, "outcome": outcome}
    result = panel_metrics([
        read("thermal_control", {"temp": {"curr": 75}, "fan": {"speed": 0, "mode": 1}, "token": "secret"}),
        read("multiwan_basic", {"info": {"enable": 0, "password": "secret"}}),
        read("mesh_backhaul_preference", {"bhmode": "wired"}),
        read("mesh_steering", {"roaming_rssi_thr": {"2g": "-65", "5g": "nan", "extra": "secret"}}),
        read("wps_info", {"wps_enable": 0, "wpa3_only": 1}),
        read("nfc_info", {"nfc_enable": 1}),
        read("port_map", {"ports": [{"label": "1(2.5G)", "speed": "2.5G", "service": "LAN", "secret": "hidden"}]}),
    ])
    assert result == {"temperature": 75, "fan_speed": 0, "multiwan": False,
        "backhaul": "wired", "roaming": {"2g": -65}, "wps": False, "nfc": True,
        "ports": [{"label": "1(2.5G)", "speed": "2.5G", "service": "LAN"}]}
    assert panel_metrics([read("thermal_control", {"temp": {"curr": 99}}, "error")]) == {}
    assert panel_metrics([read("thermal_control", {"temp": [], "fan": {"speed": "nan"}})]) == {}


@pytest.mark.parametrize("command,handler", [
    ("miwifi/router_specific", ws_api.websocket_router_specific),
    ("miwifi/router_wifi_state", ws_api.websocket_router_wifi_state),
])
async def test_panel_websocket_denies_non_admin(hass, hass_ws_client, hass_read_only_user, command, handler):
    websocket_api.async_register_command(hass, handler)
    token = await hass.auth.async_create_refresh_token(hass_read_only_user, client_id="https://test.example")
    client = await hass_ws_client(hass, hass.auth.async_create_access_token(token))
    await client.send_json({"id": 1, "type": command})
    response = await client.receive_json()
    assert response["error"]["code"] == "unauthorized"


async def test_wifi_metadata_is_scoped_without_router_requests(hass, hass_ws_client):
    entries = [MockConfigEntry(domain=DOMAIN, title=f"Router {i}") for i in range(3)]
    updaters = [router("rc01", True), router("rc06"), router("ra82")]
    hass.data[DOMAIN] = {}
    for index, (entry, updater) in enumerate(zip(entries, updaters)):
        entry.add_to_hass(hass)
        updater.data["device_mac_address"] = f"02:00:00:00:00:0{index + 1}"
        if index < 2:
            updater.data["dual_band"] = index == 0
        hass.data[DOMAIN][entry.entry_id] = {UPDATER: updater}
    websocket_api.async_register_command(hass, ws_api.websocket_router_wifi_state)
    registry = er.async_get(hass)
    unified = registry.async_get_or_create("switch", DOMAIN, f"{entries[0].entry_id}-wifi_2_4",
                                         config_entry=entries[0], suggested_object_id="house_wifi")
    secondary = registry.async_get_or_create("switch", DOMAIN, f"{entries[0].entry_id}-wifi_5_0",
                                           config_entry=entries[0], suggested_object_id="radio_b")
    client = await hass_ws_client(hass)
    await client.send_json({"id": 1, "type": "miwifi/router_wifi_state"})
    response = await client.receive_json()
    assert response["success"]
    assert [r["unified"] for r in response["result"]["routers"]] == [True, False]
    assert response["result"]["routers"][0]["switches"] == {"2g": unified.entity_id, "5g": secondary.entity_id}
    assert [r["mac"] for r in response["result"]["routers"]] == [f"02:00:00:00:00:0{i}" for i in (1, 2)]
    for updater in updaters:
        updater.luci.get.assert_not_awaited()


async def test_panel_websocket_caches_reads_and_invalidates_on_reload(hass, hass_ws_client):
    entry = MockConfigEntry(domain=DOMAIN, title="Test BE10000")
    entry.add_to_hass(hass)
    main = router("rc01", True)
    main.data["device_mac_address"] = "02:00:00:00:00:01"
    hass.data[DOMAIN] = {entry.entry_id: {UPDATER: main}}
    websocket_api.async_register_command(hass, ws_api.websocket_router_specific)
    client = await hass_ws_client(hass)
    for number in (1, 2):
        await client.send_json({"id": number, "type": "miwifi/router_specific"})
        response = await client.receive_json()
        assert response["success"]
        assert response["result"]["routers"][0]["name"] == "Test BE10000"
        assert response["result"]["routers"][0]["is_main"] is True
        assert response["result"]["routers"][0]["mac"] == "02:00:00:00:00:01"
    assert main.luci.get.await_count == 6
    replacement = router("rc01", True)
    hass.data[DOMAIN][entry.entry_id][UPDATER] = replacement
    await client.send_json({"id": 3, "type": "miwifi/router_specific"})
    assert (await client.receive_json())["success"]
    assert replacement.luci.get.await_count == 6


async def test_unknown_firmware_and_role_do_not_query():
    routers = [router("rc01", True, "1.1.57"), router("rc06", True), router("rc01")]
    assert await async_panel_reads(routers) == []
    for updater in routers:
        updater.luci.get.assert_not_awaited()
        updater.entry_id = "unsupported"
        assert "router_capabilities" not in MiWifiTopologyGraphSensor(updater).extra_state_attributes


async def test_profiled_wifi_read_targets_the_selected_router(hass, hass_ws_client):
    from custom_components.miwifi.router_capabilities import profile_for

    first, second = router("rc01", True), router("rc06")
    entries = [MockConfigEntry(domain=DOMAIN), MockConfigEntry(domain=DOMAIN)]
    hass.data[DOMAIN] = {}
    for i, (entry, updater) in enumerate(zip(entries, (first, second)), 1):
        entry.add_to_hass(hass)
        updater.entry_id = entry.entry_id
        updater.data["device_mac_address"] = f"02:00:00:00:00:0{i}"
        updater.luci.wifi_diag_detail_all = AsyncMock(return_value={"info": []})
        updater.luci.wifi_detail_all = AsyncMock(return_value={"info": [], "bsd": i - 1})
        hass.data[DOMAIN][entry.entry_id] = {UPDATER: updater}
        assert profile_for(updater.data)
    websocket_api.async_register_command(hass, ws_api.websocket_get_wifis)
    client = await hass_ws_client(hass)
    await client.send_json({"id": 1, "type": "miwifi/get_wifis", "hide_sensitive": True,
                            "router_mac": "02:00:00:00:00:02"})
    response = await client.receive_json()
    assert response["success"]
    assert response["result"]["mac"] == "02:00:00:00:00:02"
    assert response["result"]["unified"] is True
    first.luci.wifi_detail_all.assert_not_awaited()
    second.luci.wifi_detail_all.assert_awaited_once()
    await client.send_json({"id": 2, "type": "miwifi/get_wifis", "hide_sensitive": True,
                            "router_mac": "02:00:00:00:00:99"})
    assert not (await client.receive_json())["success"]
    second.luci.wifi_detail_all.assert_awaited_once()

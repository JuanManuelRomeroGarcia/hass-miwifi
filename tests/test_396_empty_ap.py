"""Live principal sightings must reach a registered tracker on an empty AP."""
from copy import deepcopy
from unittest.mock import AsyncMock, Mock, patch

import pytest
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi import updater
from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN, SIGNAL_NEW_DEVICE
from custom_components.miwifi.enum import Mode
from custom_components.miwifi.exceptions import LuciConnectionError
from custom_components.miwifi.ownership_containment import invalidate_entry, manager_for
from custom_components.miwifi.purged_clients import get_purged_clients
from tests.setup import async_mock_luci_client
from tests.test_force_load_client_refresh import _census, nodes
from tests.test_396_containment_restart import (
    AP, CLIENT, MAIN, isolated_hass, pilot, start_in_order,
)

OTHER = "02:00:00:00:00:21"


def empty():
    return {"code": 0, "list": []}


@pytest.mark.parametrize("ap_first", [False, True], ids=["principal-first", "ap-first"])
@pytest.mark.parametrize("overlap", [False, True], ids=["unique", "also-listed-by-r4"])
async def test_registered_tracker_empty_ap(hass_storage, ap_first, overlap):
    """Only R4's copy varies. The principal reports this client on R3."""
    uid = f"{DOMAIN}-{CLIENT.lower()}"
    async with pilot() as (main, ap, main_api, ap_api, row, _):
        # A previous HA session established the AP as the registered host.
        census = main_api.device_list.side_effect
        main_api.device_list.side_effect = empty
        ap_api.device_list.side_effect = census
        async with isolated_hass() as first:
            main.add_to_hass(first)
            ap.add_to_hass(first)
            assert await first.config_entries.async_setup(ap.entry_id)
            await first.async_block_till_done()
            tracker = first.data[DOMAIN]["device_tracker_entities"][uid]
            assert tracker.coordinator._entry_id == ap.entry_id
            eid = tracker.entity_id
            device_id = er.async_get(first).async_get(eid).device_id
            via = dr.async_get(first).async_get(device_id).via_device_id

        row["parent"] = AP
        main_api.device_list.side_effect = census
        ap_api.device_list.side_effect = empty
        ap_api.client_details = AsyncMock(side_effect=LuciConnectionError("invalid JSON"))
        ap_api.wifi_connect_devices = AsyncMock(side_effect=lambda: {
            "code": 0, "list": [{"mac": CLIENT, "wifiIndex": 1, "signal": 75}],
        })
        other = MockConfigEntry(domain=DOMAIN, title="other",
                                data={**ap.data, "ip_address": "192.0.2.3"},
                                options={**ap.options, "independent_ap_parent_alias": OTHER})
        other_api = Mock()
        await async_mock_luci_client(Mock(return_value=other_api))
        status = deepcopy(await ap_api.status())
        status["hardware"]["mac"] = OTHER
        other_api.status = AsyncMock(side_effect=lambda: deepcopy(status))
        other_api.topo_graph = AsyncMock(side_effect=lambda: {"code": 0, "show": 0, "graph": {}})
        other_api.wifi_connect_devices = AsyncMock(side_effect=empty)
        other_api.client_details = AsyncMock(side_effect=LuciConnectionError("invalid JSON"))
        other_api.device_list = AsyncMock(side_effect=empty)

        def factory(client, ip, *args, **kwargs):
            return {"192.0.2.1": main_api, "192.0.2.2": ap_api, "192.0.2.3": other_api}[ip]

        with patch.object(updater, "LuciClient", side_effect=factory):
            async with isolated_hass() as hass:
                other.add_to_hass(hass)
                await start_in_order(hass, main, ap, ap_first)
                if other.state.value == "not_loaded":
                    assert await hass.config_entries.async_setup(other.entry_id)
                await hass.async_block_till_done()
                domain = hass.data[DOMAIN]
                principal = domain[main.entry_id]["updater"]
                r4 = domain[other.entry_id]["updater"]
                if overlap:
                    other_api.device_list.side_effect = lambda: {
                        "code": 0, "list": [dict(deepcopy(row), parent="", type=0)],
                    }
                await r4.async_refresh()
                await hass.async_block_till_done()
                assert (CLIENT in r4.devices) == overlap
                events = []
                async_dispatcher_connect(hass, SIGNAL_NEW_DEVICE, lambda event: events.append(event["mac"]))
                assert await hass.config_entries.async_reload(ap.entry_id)
                await hass.async_block_till_done()
                host = domain[ap.entry_id]["updater"]
                assert host.last_update_success and not host.devices
                for _ in range(2):
                    await principal.async_refresh()
                    await host.async_refresh()
                    await r4.async_refresh()
                    await hass.async_block_till_done()
                entry = er.async_get(hass).async_get(eid)
                assert (entry.unique_id, entry.device_id, entry.config_entry_id) == (uid, device_id, ap.entry_id)
                assert dr.async_get(hass).async_get(device_id).via_device_id == via
                assert host.last_update_success and not host.devices
                for data in (principal.devices, domain["devices_cache"]):
                    record = data[CLIENT]
                    assert record["updater_entry_id"] == record["observed_entry_id"] == ap.entry_id
                    assert record["association_confirmed"] and record["last_activity"]
                live = domain.get("device_tracker_entities", {}).get(uid)
                state = hass.states.get(eid)
                assert live is not None, (state.state if state else None, events.count(CLIENT))
                assert live.coordinator is host
                assert state.state == "home"
                assert live._device.get("signal") == 75
                assert live._device.get("signal_unit") == "%"
                assert live._device.get("signal_source") == "wifi_connect_devices"
                # The radio read succeeds before the legacy census times out.
                before = dict(live._device)
                ap_api.wifi_connect_devices.side_effect = lambda: {
                    "code": 0, "list": [{"mac": CLIENT, "wifiIndex": 1, "signal": 64}]}
                ap_api.device_list.side_effect = LuciConnectionError("read timeout")
                ap_api.device_list.reset_mock()
                await host.async_refresh()
                await hass.async_block_till_done()
                ap_api.device_list.assert_awaited_once()
                assert host.last_update_success and not host.devices
                assert live._device == {**before, "signal": 64}
                assert domain["devices_cache"][CLIENT]["signal"] == principal.devices[CLIENT]["signal"] == 64
                assert hass.states.get(eid).state == "home"
                assert hass.states.get(eid).attributes["signal"] == 64
                assert domain["device_tracker_entities"][uid] is live and live.coordinator is host
                assert er.async_get(hass).async_get(eid).device_id == device_id
                assert dr.async_get(hass).async_get(device_id).via_device_id == via
                assert events.count(CLIENT) == 1

                # Refresh presence without polling the AP, then fire only the radio expiry.
                group = manager_for(hass, main.entry_id)
                deadline = group.ap_deadlines[CLIENT]
                with patch("custom_components.miwifi.ownership_containment.monotonic") as clock:
                    clock.return_value = deadline - 10
                    await principal.async_refresh()
                    await hass.async_block_till_done()
                    assert hass.states.get(eid).attributes["signal"] == 64
                    clock.return_value = deadline + 1
                    group.expiry_timer.cancel()
                    group._expire(hass)
                    assert hass.states.get(eid).state == "home"
                    assert live._device["association_confirmed"]
                    for data in (live._device, domain["devices_cache"][CLIENT], principal.devices[CLIENT]):
                        assert data["signal"] is data["signal_unit"] is data["signal_source"] is None
                    assert hass.states.get(eid).attributes.get("signal") is None


async def test_ap_radio_cannot_reuse_a_ticket_after_roaming(hass, nodes):
    main = nodes("192.0.2.1", MAIN, Mode.DEFAULT)
    ap = nodes("192.0.2.2", AP, Mode.ACCESS_POINT, ap_mode=True, force_load=False)
    entries = hass.config_entries
    entries.async_update_entry(entries.async_get_entry(main.entry_id), options={
        "independent_parent_empty_direct": True, "independent_no_native_mesh_confirmed": True,
    })
    entries.async_update_entry(entries.async_get_entry(ap.entry_id), options={
        CONF_IS_AP_MODE: True, "independent_ap_primary": main.entry_id,
        "independent_ap_confirmed": True, "independent_ap_parent_alias": AP,
    })
    group = manager_for(hass, main.entry_id)
    row = {"mac": CLIENT, "type": 1, "online": 1, "ip": [{"active": 1, "ip": "192.0.2.30"}]}

    def confirm(parent):
        group.observe(main, group.begin(main), {"code": 0, "list": [dict(row, parent=parent)]})

    async def delayed_read():
        confirm(AP)
        return {"code": 0, "list": [{"mac": CLIENT, "signal": 82}]}

    try:
        confirm("")
        ap.luci.wifi_connect_devices = AsyncMock(side_effect=delayed_read)
        await ap._async_prepare_devices(ap.data)
        assert group.signals[CLIENT] == (None, None, None)
        _census(ap, [deepcopy(row)])
        await ap._async_prepare_device_list(ap.data)
        assert group.signals[CLIENT] == (None, None, None)
    finally:
        invalidate_entry(hass, main.entry_id)


async def test_empty_ap_recovery_requires_live_evidence_and_enabled_registration(hass, nodes):
    """A second copy must never by itself trigger tracker creation."""
    main = nodes("192.0.2.1", MAIN, Mode.DEFAULT)
    host = nodes("192.0.2.2", AP, Mode.ACCESS_POINT, ap_mode=True)
    other = nodes("192.0.2.3", OTHER, Mode.ACCESS_POINT, ap_mode=True)
    entries = hass.config_entries
    entries.async_update_entry(entries.async_get_entry(main.entry_id), options={
        "independent_parent_empty_direct": True, "independent_no_native_mesh_confirmed": True,
    })
    for node, alias in ((host, AP), (other, OTHER)):
        entries.async_update_entry(entries.async_get_entry(node.entry_id), options={
            CONF_IS_AP_MODE: True, "independent_ap_primary": main.entry_id,
            "independent_ap_confirmed": True, "independent_ap_parent_alias": alias,
        })
    host.new_device_callback = Mock()
    registry = er.async_get(hass)
    entry = registry.async_get_or_create("device_tracker", DOMAIN, f"{DOMAIN}-{CLIENT.lower()}",
                                         config_entry=entries.async_get_entry(host.entry_id))
    other.devices[CLIENT] = {"mac": CLIENT, "entry_id": host.entry_id,
                             "updater_entry_id": host.entry_id, "router_mac": AP}
    hass.data[DOMAIN]["devices_cache"] = {CLIENT: dict(other.devices[CLIENT])}
    events = []
    async_dispatcher_connect(hass, SIGNAL_NEW_DEVICE, lambda event: events.append(event["mac"]))

    async def report(online=1):
        row = {"mac": CLIENT, "online": online, "type": 1, "parent": AP,
               "ip": [{"active": 1, "ip": "192.0.2.30"}]}
        _census(main, [row, deepcopy(row)])
        await main._async_prepare_device_list(main.data)
        await hass.async_block_till_done()

    try:
        await report(online=0)
        assert not events
        purged = get_purged_clients(hass)
        await purged.async_mark({CLIENT})
        await report(online=0)
        assert not events and await purged.async_blocked(CLIENT)
        registry.async_update_entity(entry.entity_id, disabled_by=er.RegistryEntryDisabler.USER)
        await report()
        assert not events
        registry.async_update_entity(entry.entity_id, disabled_by=None)
        await report()
        assert events == [CLIENT]
        registry.async_remove(entry.entity_id)
        await report()
        assert events == [CLIENT]
    finally:
        invalidate_entry(hass, main.entry_id)

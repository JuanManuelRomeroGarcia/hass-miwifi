"""Synthetic independent AP replay through normal HA entry setup."""
import asyncio
import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry, load_fixture
from custom_components.miwifi.const import DOMAIN, CONF_IS_AP_MODE, UPDATER
from tests.setup import OPTIONS_FLOW_DATA, async_mock_luci_client

MAIN = '02:00:00:00:00:10'
AP = '02:00:00:00:00:20'
CLIENT = '02:00:00:00:00:30'
UID = f'{DOMAIN}-{CLIENT.lower()}'


async def test_independent_ap_from_normal_setup_keeps_entity_and_follows_roaming(hass):
    row = {'mac': CLIENT, 'parent': '', 'online': 1, 'isap': 0,
           'ip': [{'active': 1, 'ip': '192.0.2.30'}], 'name': 'synthetic client'}
    main_entry = MockConfigEntry(domain=DOMAIN, title='main', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.1'},
                                 options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    ap_entry = MockConfigEntry(domain=DOMAIN, title='ap', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.2', CONF_IS_AP_MODE: True},
                               options={'independent_ap_primary': main_entry.entry_id,
                                        'independent_ap_confirmed': True,
                                        'independent_ap_parent_alias': AP})
    main_entry.add_to_hass(hass); ap_entry.add_to_hass(hass)
    main_api, ap_api = Mock(), Mock()
    await async_mock_luci_client(Mock(return_value=main_api))
    await async_mock_luci_client(Mock(return_value=ap_api))
    main_status = json.loads(load_fixture('status_data.json'))
    main_status['hardware']['mac'] = MAIN; main_status['dev'] = []
    ap_status = copy.deepcopy(main_status); ap_status['hardware']['mac'] = AP
    main_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(main_status))
    ap_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(ap_status))
    main_api.device_list = AsyncMock(side_effect=lambda: {'code': 0, 'list': [dict(copy.deepcopy(row), type=1)]})
    ap_api.device_list = AsyncMock(side_effect=lambda: {'code': 0, 'list': [dict(copy.deepcopy(row), type=0)]})
    main_api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': [{'mac': CLIENT, 'wifiIndex': 1}]})
    ap_api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': []})
    main_api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
    ap_api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
    main_api.client_details = AsyncMock(return_value={'code': 0, 'devices': []})
    ap_api.client_details = AsyncMock(return_value={'code': 0, 'devices': []})
    def factory(client, ip, *args, **kwargs):
        return main_api if ip == '192.0.2.1' else ap_api
    events=[]
    with patch('custom_components.miwifi.updater.LuciClient', side_effect=factory), patch(
        'custom_components.miwifi.compatibility.CompatibilityChecker.run',
        return_value={'device_list': True, 'wifi_config': True, 'portforward': False}), patch(
        'custom_components.miwifi.updater.asyncio', SimpleNamespace(**vars(asyncio))), patch(
        'custom_components.miwifi.updater.asyncio.sleep', new=AsyncMock()), patch(
        'custom_components.miwifi.async_start_discovery', return_value=None):
        assert await hass.config_entries.async_setup(main_entry.entry_id)
        await hass.async_block_till_done()
        if ap_entry.state.value == 'not_loaded':
            assert await hass.config_entries.async_setup(ap_entry.entry_id)
        await hass.async_block_till_done()
        assert ap_entry.state.value == 'loaded'
        entity_registry = er.async_get(hass)
        entity_id = entity_registry.async_get_entity_id('device_tracker', DOMAIN, UID)
        assert entity_id is not None
        initial = hass.data[DOMAIN]['devices_cache'][CLIENT]
        assert initial['observed_router_mac'] == MAIN
        assert str(initial['connection']) == '1'
        original = entity_registry.async_get(entity_id)
        device_registry = dr.async_get(hass)
        device_id = original.device_id
        via = device_registry.async_get(device_id).via_device_id
        tracker = hass.data[DOMAIN]['device_tracker_entities'][UID]
        host = tuple(tracker._device.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac'))
        hass.bus.async_listen('device_registry_updated', lambda e: events.append(('device', e.data.get('action'))))
        hass.bus.async_listen('entity_registry_updated', lambda e: events.append(('entity', e.data.get('action'))))
        main = hass.data[DOMAIN][main_entry.entry_id][UPDATER]
        ap = hass.data[DOMAIN][ap_entry.entry_id][UPDATER]
        for parent, updater in [('', ap), (AP, main), ('', main)]:
            row['parent'] = parent
            await updater.async_refresh()
            await hass.async_block_till_done()
            observed = hass.data[DOMAIN]['devices_cache'][CLIENT]
            assert observed['observed_router_mac'] == (AP if parent else MAIN)
            assert str(observed['connection']) == '1'
            assert tuple(observed.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            assert tracker._device['observed_router_mac'] == observed['observed_router_mac']
            assert tuple(tracker._device.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            for other in (main, ap):
                if CLIENT in other.devices:
                    copy_row = other.devices[CLIENT]
                    assert copy_row['observed_router_mac'] == observed['observed_router_mac']
                    assert str(copy_row['connection']) == '1'
                    assert tuple(copy_row.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            current = entity_registry.async_get(entity_id)
            assert current is not None and current.device_id == device_id
            assert device_registry.async_get(device_id).via_device_id == via
        assert not events

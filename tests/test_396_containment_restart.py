"""Restart two isolated HA instances using the same simulated storage."""
import asyncio
import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from homeassistant import bootstrap, loader
from homeassistant.helpers import area_registry as ar, category_registry as cr
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers import floor_registry as fr, issue_registry as ir
from homeassistant.helpers import label_registry as lr, restore_state as rs
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_test_home_assistant, load_fixture

from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN
from tests.setup import OPTIONS_FLOW_DATA, async_mock_luci_client

MAIN = '02:00:00:00:00:10'
AP = '02:00:00:00:00:20'
CLIENT = '02:00:00:00:00:30'


async def registries(hass):
    dr.async_setup(hass)
    for registry in (ar, cr, dr, er, fr, ir, lr, rs):
        await registry.async_load(hass)
    hass.data[bootstrap.DATA_REGISTRIES_LOADED] = None


@pytest.mark.parametrize('ap_first', [False, True])
async def test_restart_preserves_tracker_registry_identity(hass_storage, stop_hass, ap_first):
    main = MockConfigEntry(domain=DOMAIN, title='main', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.1'},
                           options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    ap = MockConfigEntry(domain=DOMAIN, title='ap', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.2', CONF_IS_AP_MODE: True},
                         options={'independent_ap_primary': main.entry_id, 'independent_ap_confirmed': True,
                                  'independent_ap_parent_alias': AP})
    main_api, ap_api = Mock(), Mock()
    await async_mock_luci_client(Mock(return_value=main_api))
    await async_mock_luci_client(Mock(return_value=ap_api))
    status = json.loads(load_fixture('status_data.json'))
    status['hardware']['mac'] = MAIN
    status['dev'] = []
    ap_status = copy.deepcopy(status)
    ap_status['hardware']['mac'] = AP
    main_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(status))
    ap_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(ap_status))
    row = {'mac': CLIENT, 'parent': '', 'online': 1, 'isap': 0, 'type': 1,
           'ip': [{'active': 1, 'ip': '192.0.2.30'}], 'name': 'synthetic client'}
    calls = []
    main_api.device_list = AsyncMock(side_effect=lambda: calls.append('main') or {'code': 0, 'list': [copy.deepcopy(row)]})
    ap_api.device_list = AsyncMock(side_effect=lambda: calls.append('ap') or {'code': 0, 'list': []})
    for api in (main_api, ap_api):
        api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': []})
        api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
        api.client_details = AsyncMock(return_value={'code': 0, 'devices': []})
    def factory(client, ip, *args, **kwargs):
        return main_api if ip == '192.0.2.1' else ap_api

    with patch('custom_components.miwifi.updater.LuciClient', side_effect=factory), patch(
        'custom_components.miwifi.compatibility.CompatibilityChecker.run',
        return_value={'device_list': True, 'wifi_config': True, 'portforward': False}), patch(
        'custom_components.miwifi.updater.asyncio', SimpleNamespace(**vars(asyncio))), patch(
        'custom_components.miwifi.updater.asyncio.sleep', new=AsyncMock()), patch(
        'custom_components.miwifi.async_start_discovery', return_value=None):
        async with async_test_home_assistant(asyncio.get_running_loop(), load_registries=False) as first:
            first.data.pop(loader.DATA_CUSTOM_COMPONENTS, None)
            await registries(first)
            main.add_to_hass(first)
            ap.add_to_hass(first)
            assert await first.config_entries.async_setup(main.entry_id)
            await first.async_block_till_done()
            row['parent'] = AP
            await first.data[DOMAIN][main.entry_id]['updater'].async_refresh()
            await first.async_block_till_done()
            uid = f'{DOMAIN}-{CLIENT.lower()}'
            entity_id = er.async_get(first).async_get_entity_id('device_tracker', DOMAIN, uid)
            assert entity_id
            original = er.async_get(first).async_get(entity_id)
            device_id = original.device_id
            original_host = original.config_entry_id
            original_tracker = first.data[DOMAIN]['device_tracker_entities'][uid]
            original_updater = original_tracker._updater._entry_id
            via = dr.async_get(first).async_get(device_id).via_device_id
            await first.async_stop(force=True)
        async with async_test_home_assistant(asyncio.get_running_loop(), load_registries=False) as second:
            second.data.pop(loader.DATA_CUSTOM_COMPONENTS, None)
            await registries(second)
            main2 = MockConfigEntry(domain=DOMAIN, title=main.title, data=main.data,
                                    options=main.options, entry_id=main.entry_id)
            ap2 = MockConfigEntry(domain=DOMAIN, title=ap.title, data=ap.data,
                                  options=ap.options, entry_id=ap.entry_id)
            main2.add_to_hass(second)
            ap2.add_to_hass(second)
            try:
                calls.clear()
                if ap_first:
                    async def delayed_main():
                        # Do not let the principal's census complete until the
                        # AP has actually published its own client copy.
                        async with asyncio.timeout(25):
                            while CLIENT not in getattr(
                                second.data.get(DOMAIN, {}).get(ap2.entry_id, {}).get('updater'),
                                'devices', {},
                            ):
                                await asyncio.sleep(0.01)
                        calls.append('main')
                        return {'code': 0, 'list': [copy.deepcopy(row)]}
                    main_api.device_list.side_effect = delayed_main
                    ap_api.device_list.side_effect = lambda: calls.append('ap') or {'code': 0, 'list': [dict(copy.deepcopy(row), parent='', type=0)]}
                    assert await asyncio.wait_for(second.config_entries.async_setup(ap2.entry_id), timeout=30)
                    await second.async_block_till_done()
                    assert calls and calls[0] == 'ap'
                if main2.state.value == 'not_loaded':
                    assert await second.config_entries.async_setup(main2.entry_id)
                await second.async_block_till_done()
                if ap2.state.value == 'not_loaded':
                    assert await second.config_entries.async_setup(ap2.entry_id)
                await second.async_block_till_done()
                await second.data[DOMAIN][main2.entry_id]['updater'].async_refresh()
                await second.async_block_till_done()
                registry = er.async_get(second)
                assert registry.async_get_entity_id('device_tracker', DOMAIN, uid) == entity_id
                assert registry.async_get(entity_id).device_id == device_id
                tracker = second.data[DOMAIN]['device_tracker_entities'][uid]
                assert registry.async_get(entity_id).config_entry_id == original_host
                assert tracker._updater._entry_id == original_updater
                assert tracker.coordinator is tracker._updater
                assert dr.async_get(second).async_get(device_id).via_device_id == via
                assert second.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
                assert tracker.is_connected
                last_seen = tracker._last_activity.read(str(tracker._updater.devices[CLIENT].get('last_activity')))
                assert last_seen
                with patch('custom_components.miwifi.device_tracker.time.time', return_value=last_seen + tracker._stay_online - 1):
                    tracker._handle_coordinator_update()
                    assert tracker.is_connected
                with patch('custom_components.miwifi.device_tracker.time.time', return_value=last_seen + tracker._stay_online + 1):
                    tracker._handle_coordinator_update()
                    assert not tracker.is_connected
                await tracker._updater.async_refresh()
                await second.async_block_till_done()
                assert tracker.is_connected
            finally:
                await second.async_stop(force=True)

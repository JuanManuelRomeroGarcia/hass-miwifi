"""Restart two isolated HA instances using the same simulated storage."""
import asyncio
import copy
import json
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from homeassistant import bootstrap, loader
from homeassistant.helpers import area_registry as ar, category_registry as cr
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers import floor_registry as fr, issue_registry as ir
from homeassistant.helpers import frame
from homeassistant.helpers import label_registry as lr, restore_state as rs
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_test_home_assistant, load_fixture

from custom_components import miwifi
from custom_components.miwifi import device_tracker, updater
from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN
from custom_components.miwifi.purged_clients import get_purged_clients
from tests.setup import OPTIONS_FLOW_DATA, async_mock_luci_client

MAIN = '02:00:00:00:00:10'
AP = '02:00:00:00:00:20'
CLIENT = '02:00:00:00:00:30'


async def registries(hass):
    dr.async_setup(hass)
    for registry in (ar, cr, dr, er, fr, ir, lr, rs):
        await registry.async_load(hass)
    hass.data[bootstrap.DATA_REGISTRIES_LOADED] = None


@asynccontextmanager
async def isolated_hass():
    """Always stop each core without replacing HomeAssistant used by isinstance."""
    async with async_test_home_assistant(asyncio.get_running_loop(), load_registries=False) as hass:
        try:
            hass.data.pop(loader.DATA_CUSTOM_COMPONENTS, None)
            # Match the hass fixture so Core identifies MiWiFi as a custom integration.
            frame.async_setup(hass)
            await registries(hass)
            yield hass
        finally:
            await hass.async_stop(force=True)


@asynccontextmanager
async def pilot():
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
        'custom_components.miwifi.async_start_discovery', return_value=None), patch.object(miwifi, 'DEFAULT_SLEEP', 0):
        yield main, ap, main_api, ap_api, row, calls


@pytest.mark.parametrize('ap_first', [False, True])
async def test_restart_preserves_tracker_registry_identity(hass_storage, ap_first):
    async with pilot() as (main, ap, main_api, ap_api, row, calls):
        async with isolated_hass() as first:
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
        async with isolated_hass() as second:
            main2 = MockConfigEntry(domain=DOMAIN, title=main.title, data=main.data,
                                    options=main.options, entry_id=main.entry_id)
            ap2 = MockConfigEntry(domain=DOMAIN, title=ap.title, data=ap.data,
                                  options=ap.options, entry_id=ap.entry_id)
            main2.add_to_hass(second)
            ap2.add_to_hass(second)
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


@pytest.mark.parametrize('ap_first', [False, True], ids=['principal-first', 'ap-first'])
async def test_absent_client_restored_on_registered_ap(hass_storage, ap_first):
    """Only the principal saves the row, but the AP owns the registered tracker."""
    uid = f'{DOMAIN}-{CLIENT.lower()}'
    empty = {'code': 0, 'list': []}
    async with pilot() as (main, ap, main_api, ap_api, row, _):
        census = main_api.device_list.side_effect
        main_api.device_list.side_effect = lambda: empty
        ap_api.device_list.side_effect = census
        past = updater._local_now() - timedelta(hours=1)
        async with isolated_hass() as first:
            main.add_to_hass(first)
            ap.add_to_hass(first)
            assert await first.config_entries.async_setup(ap.entry_id)
            await first.async_block_till_done()
            if main.state.value == 'not_loaded':
                assert await first.config_entries.async_setup(main.entry_id)
            main_api.device_list.side_effect = census
            with patch.object(updater, '_local_now', return_value=past):
                await first.data[DOMAIN][main.entry_id]['updater'].async_refresh()
                await first.async_block_till_done()
            tracker = first.data[DOMAIN]['device_tracker_entities'][uid]
            assert tracker.coordinator._entry_id == ap.entry_id
            tracker.coordinator.async_update_listeners()
            entity_id = tracker.entity_id
            assert first.states.get(entity_id).state == 'not_home'
            device_id = er.async_get(first).async_get(entity_id).device_id
            via = dr.async_get(first).async_get(device_id).via_device_id

        main_api.device_list.side_effect = ap_api.device_list.side_effect = lambda: empty
        async with isolated_hass() as second:
            entries = [MockConfigEntry(domain=DOMAIN, entry_id=e.entry_id, title=e.title,
                                       data=e.data, options=e.options) for e in (main, ap)]
            if ap_first:
                entries.reverse()
            for entry in entries:
                entry.add_to_hass(second)
            # Delay registration of the second coordinator until the first
            # has finished restoring. HA can otherwise set up both concurrently.
            ready = asyncio.Event()
            setup = miwifi.async_setup_entry
            restore = updater.LuciUpdater._async_prepare_device_restore

            async def ordered_setup(hass, entry):
                if entry.entry_id != entries[0].entry_id:
                    await asyncio.wait_for(ready.wait(), timeout=20)
                return await setup(hass, entry)

            async def restored(node, data):
                await restore(node, data)
                if node._entry_id == entries[0].entry_id:
                    ready.set()

            changes = []

            def record(event):
                if event.data.get('entity_id') == entity_id or event.data.get('device_id') == device_id:
                    changes.append((event.event_type, event.data['action'], tuple(event.data.get('changes', {}))))

            second.bus.async_listen('entity_registry_updated', record)
            second.bus.async_listen('device_registry_updated', record)
            with patch.object(miwifi, 'async_setup_entry', ordered_setup), patch.object(
                updater.LuciUpdater, '_async_prepare_device_restore', restored
            ), patch('custom_components.miwifi.device_tracker.MiWiFiNewDeviceNotifier.async_notify_new_device') as notify:
                for entry in entries:
                    if entry.state.value == 'not_loaded':
                        assert await second.config_entries.async_setup(entry.entry_id)
                    await second.async_block_till_done()
                notify.assert_not_called()
            domain = second.data[DOMAIN]
            principal = domain[main.entry_id]['updater']
            host = domain[ap.entry_id]['updater']
            assert principal.devices[CLIENT]['is_restored']
            tracker = domain.get('device_tracker_entities', {}).get(uid)
            assert tracker is not None
            assert tracker.available and tracker.coordinator is tracker._updater is host
            assert tracker._device['is_restored']
            assert tracker._device['last_activity'] == past.isoformat()
            assert not tracker.extra_state_attributes['association_confirmed']
            assert second.states.get(entity_id).state == 'not_home'
            # HA can refresh the original icon when adding a disconnected
            # tracker that was originally created while connected.
            if changes:
                assert changes == [('entity_registry_updated', 'update', ('original_icon',))]
                assert er.async_get(second).async_get(entity_id).original_icon == 'mdi:lan-disconnect'
                changes.clear()

            row['parent'] = AP
            main_api.device_list.side_effect = census
            await principal.async_refresh()
            host.async_update_listeners()
            await second.async_block_till_done()
            assert domain['device_tracker_entities'][uid] is tracker
            assert tracker.coordinator is tracker._updater is host
            assert tracker.extra_state_attributes['association_confirmed']
            assert not tracker._device.get('is_restored')
            assert second.states.get(entity_id).state == 'home'
            registry = er.async_get(second)
            assert registry.async_get_entity_id('device_tracker', DOMAIN, uid) == entity_id
            assert registry.async_get(entity_id).config_entry_id == ap.entry_id
            assert registry.async_get(entity_id).device_id == device_id
            assert dr.async_get(second).async_get(device_id).via_device_id == via
            assert not changes


async def test_pending_ap_restore_respects_suppression_and_live_rows(hass):
    """Only a missing, enabled, registered AP tracker can consume a pending row."""
    async with pilot() as (main, ap, *_):
        main.add_to_hass(hass)
        ap.add_to_hass(hass)
        source = SimpleNamespace(devices={}, data={})
        host = SimpleNamespace(devices={}, data={})
        domain = hass.data.setdefault(DOMAIN, {})
        domain[main.entry_id] = {'updater': source}
        domain[ap.entry_id] = {'updater': host}
        domain['devices_cache'] = {}
        domain['device_tracker_entities'] = {}
        registry = er.async_get(hass)
        rows = {}
        for i, case in enumerate(('pending', 'disabled', 'purged', 'local', 'cached', 'live', 'removed')):
            mac = f'02:00:00:00:00:{i+40:02X}'
            uid = f'{DOMAIN}-{mac.lower()}'
            rows[case] = source.devices[mac] = {
                'mac': mac, 'is_restored': True, '_independent_containment': True,
                'entry_id': ap.entry_id, 'updater_entry_id': ap.entry_id,
            }
            if case != 'removed':
                registry.async_get_or_create(
                    'device_tracker', DOMAIN, uid, config_entry=ap,
                    disabled_by=er.RegistryEntryDisabler.USER if case == 'disabled' else None,
                )
            if case == 'live':
                domain['device_tracker_entities'][uid] = object()
        await get_purged_clients(hass).async_mark({rows['purged']['mac']})
        host.devices[rows['local']['mac']] = {'online': 1}
        domain['devices_cache'][rows['cached']['mac']] = {'online': 1}
        received = []
        await device_tracker._async_restore_ap_trackers(hass, ap, host, received.append)
        assert received == [rows['pending']]
        assert await get_purged_clients(hass).async_blocked(rows['purged']['mac'])
        hass.config_entries.async_update_entry(ap, options={**ap.options, 'independent_ap_confirmed': False})
        received.clear()
        await device_tracker._async_restore_ap_trackers(hass, ap, host, received.append)
        assert not received

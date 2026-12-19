"""Synthetic independent AP replay through normal HA entry setup."""
import asyncio
import copy
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch, sentinel

import pytest
from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry, load_fixture
from custom_components.miwifi import device_tracker, helper
from custom_components.miwifi import updater as updater_module
from custom_components.miwifi.const import DOMAIN, CONF_IS_AP_MODE, UPDATER
from tests.setup import OPTIONS_FLOW_DATA, async_mock_luci_client

MAIN = '02:00:00:00:00:10'
AP = '02:00:00:00:00:20'
AP2 = '02:00:00:00:00:21'
CLIENT = '02:00:00:00:00:30'
ETHERNET = '02:00:00:00:00:31'
UID = f'{DOMAIN}-{CLIENT.lower()}'


@pytest.mark.parametrize("local_row", [True, False], ids=["local", "shared-cache"])
async def test_two_independent_aps_from_normal_setup(hass, local_row):
    row = {'mac': CLIENT, 'parent': '', 'online': 1, 'isap': 0,
           'ip': [{'active': 1, 'ip': '192.0.2.30'}], 'name': 'synthetic client'}
    main_entry = MockConfigEntry(domain=DOMAIN, title='main', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.1'},
                                 options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    ap_entry = MockConfigEntry(domain=DOMAIN, title='ap', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.2', CONF_IS_AP_MODE: True},
                               options={'independent_ap_primary': main_entry.entry_id,
                                        'independent_ap_confirmed': True,
                                        'independent_ap_parent_alias': AP})
    ap2_entry = MockConfigEntry(domain=DOMAIN, title='ap2', data=OPTIONS_FLOW_DATA | {'ip_address': '192.0.2.3', CONF_IS_AP_MODE: True},
                                options={'independent_ap_primary': main_entry.entry_id,
                                         'independent_ap_confirmed': True,
                                         'independent_ap_parent_alias': AP2})
    main_entry.add_to_hass(hass); ap_entry.add_to_hass(hass); ap2_entry.add_to_hass(hass)
    # HA can start all entries concurrently. Let the chosen host complete
    # its first census before the others can publish this client.
    host_entry = main_entry if local_row else ap_entry
    first_census = asyncio.Event()
    prepare_list = updater_module.LuciUpdater._async_prepare_device_list

    async def ordered_census(node, data):
        if node._entry_id != host_entry.entry_id:
            await asyncio.wait_for(first_census.wait(), timeout=10)
        await prepare_list(node, data)
        if node._entry_id == host_entry.entry_id:
            first_census.set()

    main_api, ap_api, ap2_api = Mock(), Mock(), Mock()
    await async_mock_luci_client(Mock(return_value=main_api))
    await async_mock_luci_client(Mock(return_value=ap_api))
    await async_mock_luci_client(Mock(return_value=ap2_api))
    main_status = json.loads(load_fixture('status_data.json'))
    main_status['hardware']['mac'] = MAIN; main_status['dev'] = []
    ap_status = copy.deepcopy(main_status); ap_status['hardware']['mac'] = AP
    ap2_status = copy.deepcopy(main_status); ap2_status['hardware']['mac'] = AP2
    main_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(main_status))
    ap_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(ap_status))
    ap2_api.status = AsyncMock(side_effect=lambda: copy.deepcopy(ap2_status))
    main_api.device_list = AsyncMock(side_effect=lambda: {'code': 0, 'list': [dict(copy.deepcopy(row), type=1)]})
    ap_api.device_list = AsyncMock(side_effect=lambda: {'code': 0, 'list': [
        dict(copy.deepcopy(row), type=0),
        {'mac': ETHERNET, 'online': 1, 'isap': 0, 'type': 0,
         'ip': [{'active': 1, 'ip': '192.0.2.31'}], 'name': 'synthetic ethernet'}]})
    ap2_api.device_list = AsyncMock(side_effect=lambda: {'code': 0, 'list': [dict(copy.deepcopy(row), type=0)]})
    main_api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': [{'mac': CLIENT, 'wifiIndex': 1}]})
    ap_api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': []})
    ap2_api.wifi_connect_devices = AsyncMock(return_value={'code': 0, 'list': []})
    main_api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
    ap_api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
    ap2_api.topo_graph = AsyncMock(return_value={'code': 0, 'show': 0, 'graph': {}})
    main_api.client_details = AsyncMock(side_effect=lambda: {
        'code': 0,
        'devices': [{
            'mac': CLIENT,
            'online': 1,
            'parent': row['parent'],
            'ip': '192.0.2.30',
            'signal': '-43',
        }],
    })
    ap_api.client_details = AsyncMock(return_value={'code': 0, 'devices': []})
    ap2_api.client_details = AsyncMock(return_value={'code': 0, 'devices': []})
    def factory(client, ip, *args, **kwargs):
        return {'192.0.2.1': main_api, '192.0.2.2': ap_api, '192.0.2.3': ap2_api}[ip]
    events=[]
    hass.bus.async_listen('device_registry_updated', lambda e: events.append(('device', e.data.get('action'))))
    hass.bus.async_listen('entity_registry_updated', lambda e: events.append(('entity', e.data.get('action'))))
    with patch('custom_components.miwifi.updater.LuciClient', side_effect=factory), patch(
        'custom_components.miwifi.compatibility.CompatibilityChecker.run',
        return_value={'device_list': True, 'wifi_config': True, 'portforward': False}), patch(
        'custom_components.miwifi.updater.asyncio', SimpleNamespace(**vars(asyncio))), patch(
        'custom_components.miwifi.updater.asyncio.sleep', new=AsyncMock()), patch(
        'custom_components.miwifi.async_start_discovery', return_value=None):
        with patch.object(updater_module.LuciUpdater, '_async_prepare_device_list', ordered_census):
            assert await hass.config_entries.async_setup(host_entry.entry_id)
            await hass.async_block_till_done()
        for entry in (main_entry, ap_entry, ap2_entry):
            if entry.state.value == 'not_loaded':
                assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert all(entry.state.value == 'loaded' for entry in (main_entry, ap_entry, ap2_entry))
        entity_registry = er.async_get(hass)
        entity_id = entity_registry.async_get_entity_id('device_tracker', DOMAIN, UID)
        assert entity_id is not None
        initial = hass.data[DOMAIN]['devices_cache'][CLIENT]
        assert initial['observed_router_mac'] == MAIN
        assert str(initial['connection']) == '1'
        wired = hass.data[DOMAIN]['devices_cache'][ETHERNET]
        assert str(wired['connection']) == '0'
        assert not wired['association_confirmed']
        assert er.async_get(hass).async_get_entity_id('device_tracker', DOMAIN, f'{DOMAIN}-{ETHERNET.lower()}')
        wired_tracker = hass.data[DOMAIN]['device_tracker_entities'][f'{DOMAIN}-{ETHERNET.lower()}']
        assert wired_tracker.is_connected
        original = entity_registry.async_get(entity_id)
        device_registry = dr.async_get(hass)
        device_id = original.device_id
        via = device_registry.async_get(device_id).via_device_id
        tracker = hass.data[DOMAIN]['device_tracker_entities'][UID]
        host = tuple(tracker._device.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac'))
        print('registry startup:', len([e for e in events if e[0] == 'device']), len([e for e in events if e[0] == 'entity']))
        events.clear()
        main = hass.data[DOMAIN][main_entry.entry_id][UPDATER]
        ap = hass.data[DOMAIN][ap_entry.entry_id][UPDATER]
        ap2 = hass.data[DOMAIN][ap2_entry.entry_id][UPDATER]
        coordinator = main if local_row else ap
        assert tracker.coordinator is tracker._updater is coordinator
        assert original.config_entry_id == host[0] == host[1] == host_entry.entry_id
        assert CLIENT in coordinator.devices
        # Principal reports valid RSSI.
        await main.async_refresh()
        await hass.async_block_till_done()

        cache = hass.data[DOMAIN]['devices_cache']

        assert cache[CLIENT]['signal'] == -43, (
            'RSSI missing immediately after principal refresh', cache[CLIENT]
        )

        # An independent AP reports the same client without RSSI.
        await ap.async_refresh()
        await hass.async_block_till_done()

        assert cache[CLIENT]['signal'] == -43, (
            'RSSI overwritten after independent AP refresh',
            cache[CLIENT]
        )

        coordinator.async_update_listeners()

        assert tracker.extra_state_attributes['signal'] == -43, (
            'RSSI lost in tracker attributes',
            tracker.extra_state_attributes
        )
        for data in (cache[CLIENT], tracker.extra_state_attributes):
            assert (data['signal_unit'], data['signal_source']) == ('dBm', 'misystem/device_list')

        # Change the confirmed association without a new RSSI.
        row['parent'] = AP
        main_api.client_details.side_effect = lambda: {
            'code': 0, 'devices': []
        }

        await main.async_refresh()
        await hass.async_block_till_done()

        assert cache[CLIENT]['association_confirmed']
        assert cache[CLIENT]['observed_router_mac'] == AP
        assert cache[CLIENT]['signal'] is None, (
            'Stale RSSI survived a confirmed roaming transition'
        )
        assert cache[CLIENT]['signal_unit'] is cache[CLIENT]['signal_source'] is None

        # Restore the original association for the existing test.
        row['parent'] = ''
        await main.async_refresh()
        await hass.async_block_till_done()

        now = updater_module._local_now()
        for parent, updater in [('', ap), (AP, main), (AP, ap2), (AP2, main),
                                (AP2, ap), ('', main)]:
            row['parent'] = parent
            now += timedelta(seconds=1)
            with patch.object(updater_module, '_local_now', return_value=now):
                await updater.async_refresh()
            await hass.async_block_till_done()
            observed = hass.data[DOMAIN]['devices_cache'][CLIENT]
            assert observed['association_confirmed']
            assert observed['last_activity'] == tracker._device['last_activity'] == now.isoformat()
            assert observed['observed_router_mac'] == (parent or MAIN)
            assert str(observed['connection']) == '1'
            assert tuple(observed.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            assert tracker._device['observed_router_mac'] == observed['observed_router_mac']
            assert tracker.is_connected
            assert tracker.extra_state_attributes['connected_via_router_mac'] == observed['observed_router_mac']
            assert tracker.extra_state_attributes['router_mac'] == host[2]
            assert tuple(tracker._device.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            for other in (main, ap, ap2):
                if CLIENT in other.devices:
                    copy_row = other.devices[CLIENT]
                    assert copy_row['observed_router_mac'] == observed['observed_router_mac']
                    assert str(copy_row['connection']) == '1'
                    assert tuple(copy_row.get(k) for k in ('entry_id', 'updater_entry_id', 'router_mac')) == host
            current = entity_registry.async_get(entity_id)
            assert current is not None and current.device_id == device_id
            assert device_registry.async_get(device_id).via_device_id == via
        assert not events
        # AP forwarded its row to AP2, but the original host still drives presence.
        assert CLIENT in main.devices and CLIENT in ap2.devices
        assert CLIENT not in ap.devices
        assert tracker.coordinator is tracker._updater is coordinator
        assert (CLIENT in coordinator.devices) == local_row
        cache = hass.data[DOMAIN]['devices_cache']
        source = coordinator.devices if local_row else cache
        assert source[CLIENT] is not tracker._device
        assert main.devices[CLIENT] is not cache[CLIENT]
        last_seen = tracker._last_activity.read(source[CLIENT]['last_activity'])
        assert last_seen

        def check_presence(timestamp, connected):
            # Tag only the expected input. An identical snapshot from the
            # other path or the tracker's previous state must not pass.
            with (
                patch.dict(source[CLIENT], _presence_probe=sentinel.source),
                patch.object(tracker, '_update_entry', wraps=tracker._update_entry) as update,
                patch.object(device_tracker, 'time', SimpleNamespace(time=lambda: timestamp)),
            ):
                coordinator.async_update_listeners()
                update.assert_called_once()
                assert update.call_args.args[0]['_presence_probe'] is sentinel.source
            assert tracker.available
            assert tracker.is_connected is connected
            assert hass.states.get(entity_id).state == ('home' if connected else 'not_home')

        expires = last_seen + tracker._stay_online
        check_presence(expires - 1, True)
        check_presence(expires, True)
        check_presence(expires + 1, False)

        # A fresh principal census must revive presence even before the AP
        # obtains a local row again. Keep the timestamp parser on the same clock.
        now += timedelta(seconds=tracker._stay_online + 3)
        clock = SimpleNamespace(time=lambda: expires + 3)
        with (
            patch.object(updater_module, '_local_now', return_value=now),
            patch.object(helper, 'time', clock),
            patch.object(device_tracker, 'time', clock),
        ):
            await main.async_refresh()
            await hass.async_block_till_done()
            assert (CLIENT in coordinator.devices) == local_row
            assert cache[CLIENT]['last_activity'] == source[CLIENT]['last_activity'] == now.isoformat()
            assert tracker._last_activity.read(cache[CLIENT]['last_activity']) == expires + 3
            check_presence(expires + 3, True)
        # Presence is computed by the unchanged hosting coordinator listener.
        await tracker._updater.async_refresh()
        await hass.async_block_till_done()
        assert tracker.is_connected
        assert tracker.coordinator is tracker._updater is coordinator
        assert entity_registry.async_get(entity_id).device_id == device_id
        assert device_registry.async_get(device_id).via_device_id == via
        assert not events
        assert await hass.config_entries.async_reload(ap2_entry.entry_id)
        await hass.async_block_till_done()
        assert not hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        await main.async_refresh()
        await hass.async_block_till_done()
        assert hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        assert await hass.config_entries.async_unload(ap2_entry.entry_id)
        await hass.async_block_till_done()
        assert not hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        assert await hass.config_entries.async_setup(ap2_entry.entry_id)
        await hass.async_block_till_done()
        assert not hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        await main.async_refresh()
        await hass.async_block_till_done()
        assert hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        main_api.device_list.side_effect = lambda: {'code': 0, 'list': None}
        await main.async_refresh()
        assert main.last_update_success
        main_api.device_list.side_effect = lambda: {'code': 0, 'list': [dict(copy.deepcopy(row), type=1)]}
        assert await hass.config_entries.async_unload(main_entry.entry_id)
        await hass.async_block_till_done()
        assert not hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        assert await hass.config_entries.async_setup(main_entry.entry_id)
        await hass.async_block_till_done()
        assert hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']
        # While entries reload, an automatic principal poll is allowed, but
        # must not provide a fresh sighting before we check invalidation.
        from custom_components.miwifi.ownership_containment import manager_for
        previous_manager = manager_for(hass, main_entry.entry_id)
        assert previous_manager.decisions[CLIENT].owner == main_entry.entry_id
        live_census = main_api.device_list.side_effect
        main_api.device_list.side_effect = lambda: {'code': 0, 'list': []}
        for entry in (ap_entry, ap2_entry):
            hass.config_entries.async_update_entry(entry, options={**entry.options, 'independent_ap_confirmed': False})
        await hass.async_block_till_done()
        assert manager_for(hass, main_entry.entry_id) is None
        assert not previous_manager.decisions

        hass.config_entries.async_update_entry(ap_entry, options={**ap_entry.options, 'independent_ap_confirmed': True})
        await hass.async_block_till_done()
        manager = manager_for(hass, main_entry.entry_id)
        assert manager is not previous_manager
        assert CLIENT not in manager.decisions
        assert not hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']

        # Once the new principal census is allowed, the same client is
        # legitimately confirmed again.
        main_api.device_list.side_effect = live_census
        reloaded_main = hass.data[DOMAIN][main_entry.entry_id][UPDATER]
        await reloaded_main.async_refresh()
        await hass.async_block_till_done()
        assert manager_for(hass, main_entry.entry_id) is manager
        decision = manager.decisions[CLIENT]
        assert decision.source == decision.owner == main_entry.entry_id
        assert hass.data[DOMAIN]['devices_cache'][CLIENT]['association_confirmed']

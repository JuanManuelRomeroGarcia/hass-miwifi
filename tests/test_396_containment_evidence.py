"""Focused checks of the opt-in census containment."""
from types import SimpleNamespace
from unittest.mock import Mock

from custom_components.miwifi.const import ATTR_DEVICE_MAC_ADDRESS, CONF_IS_AP_MODE, DOMAIN
from custom_components.miwifi.enum import Connection
from custom_components.miwifi.ownership_containment import invalidate_entry, manager_for

MAIN = '02:00:00:00:00:10'
AP = '02:00:00:00:00:20'
CLIENT = '02:00:00:00:00:30'


def context(enabled=True):
    main = SimpleNamespace(entry_id='main', options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True}, data={})
    ap = SimpleNamespace(entry_id='ap', options={
        'independent_ap_primary': 'main', 'independent_ap_confirmed': enabled,
        'independent_ap_parent_alias': AP}, data={CONF_IS_AP_MODE: True})
    hass = SimpleNamespace(config_entries=SimpleNamespace(async_entries=lambda _: [main, ap]), data={DOMAIN: {}})
    return hass


def test_unconfigured_never_enables_containment():
    assert manager_for(context(False), 'main') is None
    assert manager_for(context(True), 'unrelated') is None


def test_unknown_topology_requires_explicit_no_mesh_confirmation():
    hass = context()
    hass.config_entries.async_entries(DOMAIN)[0].options.pop('independent_no_native_mesh_confirmed')
    assert manager_for(hass, 'main') is None


def test_native_mesh_node_outside_independent_group_vetoes_group():
    hass = context()
    main, ap = hass.config_entries.async_entries(DOMAIN)
    main.options['independent_no_native_mesh_confirmed'] = True
    main.data['ip_address'] = '192.0.2.1'
    ap.data['ip_address'] = '192.0.2.2'
    graph = {'graph': {'ip': '192.0.2.1', 'leafs': [{'ip': '192.0.2.99'}]}}
    hass.data[DOMAIN]['main'] = {'updater': SimpleNamespace(data={'topo_graph': graph})}
    assert manager_for(hass, 'main') is None


def test_native_mesh_graph_containing_only_the_configured_ap_vetoes_group():
    hass = context()
    main, ap = hass.config_entries.async_entries(DOMAIN)
    main.data['ip_address'] = '192.0.2.1'
    ap.data['ip_address'] = '192.0.2.2'
    graph = {'graph': {'ip': '192.0.2.99', 'leafs': [{'ip': '192.0.2.2'}]}}
    hass.data[DOMAIN]['ap'] = {'updater': SimpleNamespace(data={'topo_graph': graph})}
    assert manager_for(hass, 'main') is None


def test_overlapping_independent_groups_fail_closed():
    hass = context()
    main, ap = hass.config_entries.async_entries(DOMAIN)
    other = SimpleNamespace(entry_id='other', options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True}, data={})
    main.data[CONF_IS_AP_MODE] = True
    main.options.update({'independent_ap_primary': 'other', 'independent_ap_confirmed': True,
                         'independent_ap_parent_alias': MAIN})
    hass.config_entries.async_entries = lambda _: [main, ap, other]
    assert manager_for(hass, 'ap') is None
    assert manager_for(hass, 'other') is None


def test_positive_mesh_topology_vetoes_explicit_group():
    hass = context()
    main, ap = hass.config_entries.async_entries(DOMAIN)
    main.data['ip_address'] = '192.0.2.1'
    ap.data['ip_address'] = '192.0.2.2'
    graph = {'graph': {'ip': '192.0.2.1', 'leafs': [{'ip': '192.0.2.2'}]}}
    hass.data[DOMAIN]['main'] = {'updater': SimpleNamespace(data={'topo_graph': graph})}
    assert manager_for(hass, 'main') is None
    assert manager_for(hass, 'ap') is None


def test_mesh_evidence_invalidates_an_existing_group():
    hass, manager, updater, row = confirmed_context()
    main, ap = hass.config_entries.async_entries(DOMAIN)
    main.data['ip_address'] = '192.0.2.1'
    ap.data['ip_address'] = '192.0.2.2'
    cached = manager.overlay(hass, 'main', row.copy())
    hass.data[DOMAIN]['devices_cache'] = {CLIENT: cached}
    updater.data['topo_graph'] = {'graph': {'ip': '192.0.2.1', 'leafs': [{'ip': '192.0.2.2'}]}}
    assert manager_for(hass, 'main') is None
    assert not cached['association_confirmed']


def test_ap_cannot_claim_before_authoritative_census_and_ethernet_is_kept():
    hass = context()
    manager = manager_for(hass, 'ap')
    row = {'mac': CLIENT, 'entry_id': 'ap', 'updater_entry_id': 'ap',
           'router_mac': AP, 'connection': Connection.LAN}
    first = manager.overlay(hass, 'ap', row.copy())
    assert first['connection'] == Connection.LAN
    assert first['observed_router_mac'] is None
    assert first['association_confirmed'] is False
    updater = SimpleNamespace(_entry_id='main', hass=hass, data={ATTR_DEVICE_MAC_ADDRESS: MAIN},
                              _scan_interval=30, timeout=10,
                              _resolve_connection=lambda _: Connection.LAN)
    hass.data[DOMAIN]['main'] = {'updater': updater}
    ticket = manager.begin(updater)
    manager.observe(updater, ticket, {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': '', 'ip': [{'active': 1}]}]})
    result = manager.overlay(hass, 'ap', row.copy())
    assert result['connection'] == Connection.LAN
    assert result['observed_router_mac'] == MAIN
    assert result['association_confirmed'] is True


def test_purge_rejects_pending_census():
    hass = context()
    manager = manager_for(hass, 'main')
    updater = SimpleNamespace(_entry_id='main', hass=hass, data={ATTR_DEVICE_MAC_ADDRESS: MAIN},
                              _scan_interval=30, timeout=10,
                              _resolve_connection=lambda _: Connection.WIFI_2_4)
    hass.data[DOMAIN]['main'] = {'updater': updater}
    ticket = manager.begin(updater)
    manager.purge({CLIENT})
    manager.observe(updater, ticket, {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': '', 'ip': [{'active': 1}]}]})
    assert CLIENT not in manager.decisions


def confirmed_context():
    hass = context()
    manager = manager_for(hass, 'main')
    updater = SimpleNamespace(_entry_id='main', hass=hass, data={ATTR_DEVICE_MAC_ADDRESS: MAIN},
                              _scan_interval=30, timeout=10,
                              _resolve_connection=lambda _: Connection.WIFI_2_4)
    hass.data[DOMAIN]['main'] = {'updater': updater}
    manager.observe(updater, manager.begin(updater), {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': '', 'ip': [{'active': 1}]}]})
    row = {'mac': CLIENT, 'entry_id': 'main', 'updater_entry_id': 'main',
           'router_mac': MAIN, 'connection': Connection.WIFI_2_4}
    assert manager.overlay(hass, 'main', row.copy())['association_confirmed']
    return hass, manager, updater, row


def test_unloaded_source_cannot_confirm_association():
    hass, manager, updater, row = confirmed_context()
    hass.data[DOMAIN].pop('main')
    assert not manager.overlay(hass, 'ap', row.copy())['association_confirmed']


def test_unloaded_target_cannot_confirm_ap_association():
    hass, manager, updater, row = confirmed_context()
    manager.observe(updater, manager.begin(updater), {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}]})
    observed = manager.overlay(hass, 'main', row.copy())
    assert not observed['association_confirmed'] or observed['observed_router_mac'] != AP


def test_target_reload_requires_new_valid_evidence():
    hass, manager, updater, row = confirmed_context()
    hass.data[DOMAIN]['ap'] = {'updater': object()}
    payload = {'code': 0, 'list': [{'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}]}
    manager.observe(updater, manager.begin(updater), payload)
    assert manager.overlay(hass, 'main', row.copy())['observed_router_mac'] == AP
    hass.data[DOMAIN]['ap'] = {'updater': object()}
    assert not manager.overlay(hass, 'main', row.copy())['association_confirmed']
    manager.observe(updater, manager.begin(updater), payload)
    assert manager.overlay(hass, 'main', row.copy())['association_confirmed']


def test_interception_requires_fresh_matching_group_evidence():
    hass, manager, updater, row = confirmed_context()
    hass.data[DOMAIN]['ap'] = {'updater': object()}
    manager.observe(updater, manager.begin(updater), {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}]})
    assert manager.should_intercept(hass, 'main', CLIENT, AP)
    assert not manager.should_intercept(hass, 'main', CLIENT, '02:00:00:00:00:99')
    assert not manager.should_intercept(hass, 'ap', CLIENT, AP)
    hass.data[DOMAIN]['ap'] = {'updater': object()}
    assert not manager.should_intercept(hass, 'main', CLIENT, AP)


def test_source_replacement_empty_census_does_not_rehabilitate_evidence():
    hass, manager, updater, row = confirmed_context()
    cached = manager.overlay(hass, 'main', row.copy())
    hass.data[DOMAIN]['devices_cache'] = {CLIENT: cached}
    replacement = SimpleNamespace(_entry_id='main', hass=hass, data={ATTR_DEVICE_MAC_ADDRESS: MAIN},
                                  _scan_interval=30, timeout=10,
                                  _resolve_connection=lambda _: Connection.WIFI_2_4)
    hass.data[DOMAIN]['main'] = {'updater': replacement}
    manager.observe(replacement, manager.begin(replacement), {'code': 0, 'list': []})
    assert not cached['association_confirmed']
    assert not manager.overlay(hass, 'main', row.copy())['association_confirmed']


def test_reactivation_does_not_restore_old_evidence():
    hass, manager, updater, row = confirmed_context()
    entries = hass.config_entries.async_entries(DOMAIN)
    # Keep the same entry objects across configuration changes.
    hass.config_entries.async_entries = lambda _: entries
    entries[1].options['independent_ap_confirmed'] = False
    assert manager_for(hass, 'main') is None
    entries[1].options['independent_ap_confirmed'] = True
    replacement = manager_for(hass, 'main')
    assert not replacement.overlay(hass, 'main', row.copy())['association_confirmed']


def test_config_change_invalidates_published_state_before_listener():
    hass, manager, updater, row = confirmed_context()
    entries = hass.config_entries.async_entries(DOMAIN)
    hass.config_entries.async_entries = lambda _: entries
    cached = manager.overlay(hass, 'main', row.copy())
    hass.data[DOMAIN]['devices_cache'] = {CLIENT: cached}
    entries[1].options['independent_ap_confirmed'] = False
    assert manager_for(hass, 'main') is None
    assert not cached['association_confirmed']


def test_null_census_list_is_ignored():
    hass, manager, updater, row = confirmed_context()
    manager.observe(updater, manager.begin(updater), {'code': 0, 'list': None})


def test_invalidation_does_not_invoke_reparent_writer():
    hass, manager, updater, row = confirmed_context()
    managed = manager.overlay(hass, 'main', row.copy())
    tracker = SimpleNamespace(_device=managed, update_from_router=Mock(), async_write_ha_state=Mock())
    hass.data[DOMAIN]['device_tracker_entities'] = {f'{DOMAIN}-{CLIENT.lower()}': tracker}
    invalidate_entry(hass, 'main')
    assert not tracker._device['association_confirmed']
    tracker.update_from_router.assert_not_called()
    tracker.async_write_ha_state.assert_called_once()


def test_expiry_clears_published_confirmation_without_another_census(monkeypatch):
    import custom_components.miwifi.ownership_containment as containment
    now = [10.0]
    monkeypatch.setattr(containment, 'monotonic', lambda: now[0])
    hass, manager, updater, row = confirmed_context()
    manager.record_signal(updater, (manager.last[CLIENT], updater, manager.purge_generation),
                          CLIENT, -43, None)
    cached = manager.overlay(hass, 'main', row.copy())
    assert cached['signal'] == -43
    hass.data[DOMAIN]['devices_cache'] = {CLIENT: cached}
    tracker = SimpleNamespace(_device=dict(cached), async_write_ha_state=Mock())
    hass.data[DOMAIN]['device_tracker_entities'] = {f'{DOMAIN}-{CLIENT.lower()}': tracker}
    callbacks = []
    hass.loop = SimpleNamespace(call_later=lambda delay, cb, *args: callbacks.append(lambda: cb(*args)) or Mock())
    manager.schedule_expiry(hass)
    assert callbacks
    now[0] = 109.0
    for source in ('ap', 'main'):
        assert manager.overlay(hass, source, cached.copy())['signal'] == -43
    now[0] = 111.0
    callbacks[-1]()
    assert not cached['association_confirmed']
    assert not tracker._device['association_confirmed']
    for data in (cached, tracker._device):
        assert data['signal'] is data['signal_unit'] is data['signal_source'] is None


def test_signal_requires_current_wireless_owner_and_live_read():
    hass, manager, main, row = confirmed_context()
    ap = SimpleNamespace(_entry_id='ap')
    hass.data[DOMAIN]['ap'] = {'updater': ap}
    client = {'mac': CLIENT, 'parent': '', 'ip': [{'active': 1}]}

    def observe(**changes):
        ticket = manager.begin(main)
        manager.observe(main, ticket, {'code': 0, 'list': [dict(client, **changes)]})
        return ticket

    def signal():
        replay = dict(row, signal=-43, signal_unit='dBm', signal_source='misystem/device_list')
        data = manager.overlay(hass, 'ap', replay)
        return data['signal'], data['signal_unit'], data['signal_source']

    absent = (None, None, None)
    ticket = observe()
    manager.record_signal(main, ticket, CLIENT, -43, 80)
    manager.record_signal(ap, manager.begin(ap), CLIENT, -65, 50)
    assert signal() == (-43, 'dBm', 'misystem/device_list')
    moved = observe(parent=AP)
    manager.record_signal(main, ticket, CLIENT, -43, None)
    manager.record_signal(main, moved, CLIENT, None, 80)
    assert signal() == absent
    for quality in (-55, 101, 0, 100):
        manager.record_signal(ap, manager.begin(ap), CLIENT, None, quality)
        assert signal() == (absent if quality not in (0, 100) else
                            (quality, '%', 'wifi_connect_devices'))
    observe(parent=AP, online=0)
    assert signal() == absent
    main._resolve_connection = lambda _: Connection.LAN
    manager.record_signal(main, observe(), CLIENT, -43, 70)
    assert signal() == absent


def test_ap_radio_respects_owner_expiry_reload_and_dbm(monkeypatch):
    import custom_components.miwifi.ownership_containment as containment

    now = [10.0]
    monkeypatch.setattr(containment, 'monotonic', lambda: now[0])
    hass, manager, main, row = confirmed_context()
    ap = SimpleNamespace(hass=hass, _entry_id='ap')
    hass.data[DOMAIN]['ap'] = {'updater': ap}
    payload = {'code': 0, 'list': [{'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}]}
    earlier = manager.begin(ap)
    ticket = manager.begin(main)
    manager.observe(main, ticket, payload)
    cached = manager.overlay(hass, 'main', dict(row, first_seen='first', last_activity='last'))
    hass.data[DOMAIN]['devices_cache'] = {CLIENT: cached}
    before = cached.copy()
    manager.publish_ap_radio(ap, earlier, {CLIENT: 70})
    assert cached == before
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 0})
    assert cached == dict(before, signal=0, signal_unit='%', signal_source='wifi_connect_devices')
    now[0] = 111.0
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 87})
    assert cached['signal'] == 0
    manager._expire(hass)
    assert cached['signal'] is None and not cached['association_confirmed']
    ticket = manager.begin(main)
    manager.observe(main, ticket, payload)
    manager.record_signal(main, ticket, CLIENT, -43, None)
    manager.overlay(hass, 'main', cached)
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 75})
    assert cached['signal'] == -43 and cached['signal_unit'] == 'dBm'
    manager.observe(main, manager.begin(main), payload)
    manager.overlay(hass, 'main', cached)
    pending = manager.begin(ap)
    hass.data[DOMAIN]['ap']['updater'] = SimpleNamespace(hass=hass, _entry_id='ap')
    manager.publish_ap_radio(ap, pending, {CLIENT: 75})
    assert cached['signal'] is None


def test_ap_radio_does_not_replace_a_newer_sample_with_a_delayed_response():
    hass, manager, main, row = confirmed_context()
    ap = SimpleNamespace(hass=hass, _entry_id='ap')
    hass.data[DOMAIN]['ap'] = {'updater': ap}
    manager.observe(main, manager.begin(main), {'code': 0, 'list': [
        {'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}]})
    older, newer = manager.begin(ap), manager.begin(ap)
    manager.publish_ap_radio(ap, newer, {CLIENT: 71})
    manager.publish_ap_radio(ap, older, {CLIENT: 22})
    assert manager.overlay(hass, 'main', row)['signal'] == 71


def test_external_router_cannot_overwrite_managed_copy():
    from custom_components.miwifi.updater import LuciUpdater
    hass, manager, principal, row = confirmed_context()
    protected = manager.overlay(hass, 'main', row.copy())
    target = SimpleNamespace(_entry_id='main', devices={CLIENT: dict(protected)})
    outsider = LuciUpdater.__new__(LuciUpdater)
    outsider.hass = hass
    outsider.ip = '192.0.2.9'
    outsider._entry_id = 'outside'
    outsider.data = {}
    outsider.is_force_load = False
    outsider._build_device = lambda *_: {'mac': CLIENT, 'entry_id': 'outside',
        'updater_entry_id': 'outside', 'router_mac': '02:00:00:00:00:99',
        'connection': Connection.LAN, 'name': 'updated'}
    assert outsider._mass_update_device({'mac': CLIENT, 'name': 'updated'},
                                        {'192.0.2.1': {'updater': target}})
    result = target.devices[CLIENT]
    for key in ('entry_id', 'updater_entry_id', 'router_mac', 'connection',
                'association_confirmed', 'observed_router_mac', 'observed_entry_id'):
        assert result.get(key) == protected.get(key)
    assert result['name'] == 'updated'

    # A copy outside a managed group keeps the preexisting updater behavior.
    target._entry_id = 'unmanaged'
    target.devices[CLIENT] = dict(row)
    assert outsider._mass_update_device({'mac': CLIENT}, {'192.0.2.1': {'updater': target}})
    assert target.devices[CLIENT]['entry_id'] == 'outside'
    assert target.devices[CLIENT]['connection'] == Connection.LAN


async def test_ap_quality_has_its_own_deadline(hass, monkeypatch, request):
    from homeassistant.core import callback
    from homeassistant.components.sensor import SensorEntityDescription

    import custom_components.miwifi.ownership_containment as containment
    from custom_components.miwifi.sensor import KEY_SIGNAL_QUALITY, MiWifiDeviceAttributeSensor

    now = 10.0
    monkeypatch.setattr(containment, 'monotonic', lambda: now)
    context_hass, manager, main, row = confirmed_context()
    request.addfinalizer(manager.invalidate)
    hass.data[DOMAIN] = context_hass.data[DOMAIN]
    monkeypatch.setattr(containment, 'configured_group', lambda _: {'main': {AP: 'ap'}})
    main.hass = hass
    main.async_add_listener = Mock()
    domain = hass.data[DOMAIN]
    ap = SimpleNamespace(hass=hass, _entry_id='ap')
    domain['ap'] = {'updater': ap}
    client = {'mac': CLIENT, 'parent': AP, 'ip': [{'active': 1}]}

    def census():
        manager.observe(main, manager.begin(main), {'list': [client]})

    census()
    cached = manager.overlay(hass, 'main', row.copy())
    domain['devices_cache'] = {CLIENT: cached}
    main.devices = {CLIENT: cached.copy()}
    tracker = SimpleNamespace(_device=cached.copy(), async_write_ha_state=Mock())
    domain['device_tracker_entities'] = {CLIENT: tracker}
    sensor = MiWifiDeviceAttributeSensor(main, cached, SensorEntityDescription(key=KEY_SIGNAL_QUALITY))
    sensor.hass = hass
    published = []

    @callback
    def write_sensor():
        published.append(sensor.native_value)

    monkeypatch.setattr(sensor, 'async_write_ha_state', write_sensor)
    await sensor.async_added_to_hass()

    def check(value):
        expected = (value, '%', 'wifi_connect_devices') if value is not None else (None,) * 3
        for data in (cached, tracker._device, main.devices[CLIENT],
                     manager.overlay(hass, 'main', row.copy())):
            assert data['association_confirmed']
            assert (data['signal'], data['signal_unit'], data['signal_source']) == expected
        assert sensor.native_value == {75: 'very_strong', 64: 'strong', None: None}[value]

    now = 20.0
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 75})
    check(75)
    now = 80.0
    census()
    check(75)
    assert published[-1] == sensor.native_value
    old = manager.begin(ap)
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 101})
    check(75)
    assert 39 < manager.expiry_timer.when() - hass.loop.time() < 41
    manager.expiry_timer.cancel()
    tracker.async_write_ha_state.reset_mock()
    now = 121.0
    manager._expire(hass)
    tracker.async_write_ha_state.assert_called_once()
    check(None)
    assert published[-1] is None
    manager.publish_ap_radio(ap, old, {CLIENT: 82})
    check(None)
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 64})
    check(64)
    assert published[-1] == sensor.native_value
    client['parent'] = ''
    census()
    check(None)
    client['parent'] = AP
    census()
    check(None)
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 75})
    check(75)
    main._resolve_connection = lambda _: Connection.WIFI_5_0
    census()
    check(None)
    manager.publish_ap_radio(ap, manager.begin(ap), {CLIENT: 64})
    check(64)
    pending = manager.begin(ap)
    invalidate_entry(hass, 'ap')
    manager.publish_ap_radio(ap, pending, {CLIENT: 75})
    assert not tracker._device['association_confirmed']
    assert cached['signal'] is tracker._device['signal'] is published[-1] is None

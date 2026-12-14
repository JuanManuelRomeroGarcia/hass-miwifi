"""Regression for the reported RC06/R3/R4 graph; synthetic, not a raw capture."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN
from custom_components.miwifi.ownership_containment import configured_group, manager_for

MAIN = '192.0.2.1'
R3 = '192.0.2.83'
R4 = '192.0.2.242'
R3_ALIAS = '02:00:00:00:00:03'
R4_ALIAS = '02:00:00:00:00:04'


def context():
    principal = SimpleNamespace(entry_id='main', data={'ip_address': MAIN}, options={
        'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    aps = [SimpleNamespace(entry_id=name, data={'ip_address': ip, CONF_IS_AP_MODE: True},
                           options={'independent_ap_primary': 'main', 'independent_ap_confirmed': True,
                                    'independent_ap_parent_alias': alias})
           for name, ip, alias in [('r3', R3, R3_ALIAS), ('r4', R4, R4_ALIAS)]]
    entries = [principal, *aps]
    graph = {'ip': MAIN, 'hardware': 'RC06', 'mode': 0, 'is_main': True,
             'leafs': [{'ip': ip, 'hardware': name.upper(), 'mode': 2,
                        'link_type': 'unknown', 'internet': 0}
                       for name, ip in [('r3', R3), ('r4', R4)]],
             'auto_reason': 'leafs=2, nodes=0, show=1, mode=0, assoc=None'}
    hass = SimpleNamespace(config_entries=SimpleNamespace(async_entries=lambda _: entries),
                           data={DOMAIN: {}})
    attach_graph(hass, 'main', graph)
    return hass, entries, graph


def attach_graph(hass, source, graph):
    hass.data[DOMAIN][source] = {'updater': SimpleNamespace(data={'topo_graph': {
        'code': 0, 'show': 1, 'graph': graph}})}


def test_reported_flat_two_ap_graph_is_eligible():
    hass, _, _ = context()
    assert configured_group(hass) == {'main': {R3_ALIAS: 'r3', R4_ALIAS: 'r4'}}
    manager = manager_for(hass, 'main')
    assert manager is not None
    assert manager_for(hass, 'r3') is manager
    assert manager_for(hass, 'r4') is manager


def test_explicit_empty_arrays_and_string_numbers_are_supported():
    hass, _, graph = context()
    graph.update(mode='0', nodes=[])
    for leaf in graph['leafs']:
        leaf.update(mode='2', internet='0', nodes=[], leafs=[])
    assert configured_group(hass)


@pytest.mark.parametrize('mode', [1, 3, 4, 8, 9, None, 'invalid'])
def test_other_leaf_roles_keep_veto(mode):
    hass, _, graph = context()
    graph['leafs'][0]['mode'] = mode
    assert configured_group(hass) == {}


@pytest.mark.parametrize('change', [
    {'link_type': 'wired'}, {'link_type': 'wireless'}, {'internet': 1},
    {'assoc': 1}, {'ip': '192.0.2.99'}, {'ip': None},
    {'leafs': [{'ip': '192.0.2.99'}]}, {'nodes': [{}]}, {'nodes': None},
    {'is_main': True},
])
def test_ambiguous_or_conflicting_leaf_keeps_veto(change):
    hass, _, graph = context()
    graph['leafs'][0].update(change)
    assert configured_group(hass) == {}


@pytest.mark.parametrize('change', [
    {'mode': 9}, {'is_main': False}, {'assoc': 1},
    {'nodes': [{'ip': '192.0.2.99', 'mode': 3}]}, {'nodes': None},
])
def test_ambiguous_or_mesh_root_keeps_veto(change):
    hass, _, graph = context()
    graph.update(change)
    assert configured_group(hass) == {}


def test_unenrolled_extra_leaf_keeps_veto():
    hass, _, graph = context()
    graph['leafs'].append(dict(graph['leafs'][0], ip='192.0.2.99'))
    assert configured_group(hass) == {}


def test_duplicate_leaf_and_partial_graph_keep_veto():
    hass, _, graph = context()
    graph['leafs'].append(deepcopy(graph['leafs'][0]))
    assert configured_group(hass) == {}
    graph['leafs'] = graph['leafs'][:1]
    assert configured_group(hass) == {}


@pytest.mark.parametrize('key', ['independent_ap_confirmed', CONF_IS_AP_MODE])
def test_each_ap_must_be_explicitly_configured(key):
    hass, entries, _ = context()
    entries[1].options[key] = False
    assert configured_group(hass) == {}


@pytest.mark.parametrize('key', ['independent_no_native_mesh_confirmed', 'independent_parent_empty_direct'])
def test_main_confirmations_remain_mandatory(key):
    hass, entries, _ = context()
    entries[0].options[key] = False
    assert configured_group(hass) == {}


def test_duplicate_alias_keeps_veto():
    hass, entries, _ = context()
    entries[2].options['independent_ap_parent_alias'] = R3_ALIAS
    assert configured_group(hass) == {}


def test_other_graph_can_veto_even_when_main_matches():
    hass, _, _ = context()
    attach_graph(hass, 'external', {'ip': '192.0.2.99', 'leafs': [{'ip': R4, 'mode': 2}]})
    assert configured_group(hass) == {}


def test_native_role_in_ap_own_graph_vetoes_even_without_children():
    hass, _, _ = context()
    attach_graph(hass, 'r4', {'ip': R4, 'mode': 3})
    assert configured_group(hass) == {}


def test_unrelated_native_mesh_graph_does_not_disable_group():
    hass, _, _ = context()
    attach_graph(hass, 'unrelated', {'ip': '192.0.2.98', 'mode': 9,
                                     'leafs': [{'ip': '192.0.2.99', 'mode': 3}]})
    assert configured_group(hass)


def test_only_existing_group_sources_can_allow_exception():
    hass, _, graph = context()
    hass.data[DOMAIN].pop('main')
    attach_graph(hass, 'unrelated', graph)
    assert configured_group(hass) == {}


def test_legacy_unknown_leaf_veto_is_retained():
    hass, _, _ = context()
    attach_graph(hass, 'main', {'ip': MAIN, 'leafs': [{'ip': R3}]})
    assert configured_group(hass) == {}


def test_no_graph_preserves_explicit_opt_in_startup():
    hass, _, _ = context()
    hass.data[DOMAIN].clear()
    assert configured_group(hass)


def test_late_conflicting_graph_invalidates_existing_manager():
    hass, _, graph = context()
    manager = manager_for(hass, 'main')
    assert manager is not None
    manager.hosts['02:00:00:00:00:10'] = {'entry_id': 'main'}
    graph['leafs'][0]['mode'] = 3
    assert manager_for(hass, 'main') is None
    assert not hass.data[DOMAIN]['_experimental_containment']
    assert manager.purge_generation == 1
    graph['leafs'][0]['mode'] = 2
    replacement = manager_for(hass, 'main')
    assert replacement is not None and replacement is not manager
    assert replacement.hosts == {} and replacement.decisions == {}


def test_eligible_graph_allows_roaming_without_moving_tracker_host():
    from custom_components.miwifi.const import ATTR_DEVICE_MAC_ADDRESS
    from custom_components.miwifi.enum import Connection

    hass, _, _ = context()
    main_mac = '02:00:00:00:00:01'
    client = '02:00:00:00:00:10'
    main = hass.data[DOMAIN]['main']['updater']
    main._entry_id, main.hass = 'main', hass
    main.data[ATTR_DEVICE_MAC_ADDRESS] = main_mac
    main._scan_interval, main.timeout = 60, 10
    main._resolve_connection = lambda row: Connection(row['type'])
    attach_graph(hass, 'r3', {'ip': R3, 'mode': 2})
    attach_graph(hass, 'r4', {'ip': R4, 'mode': 2})
    host = {'mac': client, 'entry_id': 'main', 'updater_entry_id': 'main',
            'router_mac': main_mac, 'connection': Connection.WIFI_5_0}
    tracker = SimpleNamespace(_device=host.copy())
    hass.data[DOMAIN]['device_tracker_entities'] = {f'{DOMAIN}-{client.lower()}': tracker}
    manager = manager_for(hass, 'main')
    assert manager is not None
    for parent, owner, observed in [('', 'main', main_mac),
                                    (R4_ALIAS, 'r4', R4_ALIAS),
                                    ('', 'main', main_mac)]:
        manager.observe(main, manager.begin(main), {'code': 0, 'list': [
            {'mac': client, 'parent': parent, 'type': 2, 'ip': [{'active': 1}]}]})
        result = manager.overlay(hass, owner, dict(host, entry_id=owner,
                                                   updater_entry_id=owner,
                                                   router_mac=observed))
        assert result['association_confirmed'] is True
        assert result['observed_router_mac'] == observed
        assert result['observed_entry_id'] == owner
        assert result['entry_id'] == result['updater_entry_id'] == 'main'
        assert result['router_mac'] == main_mac
        assert result['connection'] == Connection.WIFI_5_0
        tracker._device = result
    # A contradictory graph also invalidates the previously published state.
    tracker.async_write_ha_state = lambda: None
    hass.data[DOMAIN]['devices_cache'] = {client: tracker._device.copy()}
    main.data['topo_graph']['graph']['leafs'][1]['mode'] = 3
    assert manager_for(hass, 'main') is None
    assert tracker._device['association_confirmed'] is False
    assert hass.data[DOMAIN]['devices_cache'][client]['association_confirmed'] is False

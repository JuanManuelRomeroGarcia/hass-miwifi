"""A restored tracker keeps its registry host when an AP reports first."""
from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN
from custom_components.miwifi.ownership_containment import manager_for


async def test_existing_tracker_host_is_not_chosen_by_first_census(hass):
    main = MockConfigEntry(domain=DOMAIN, title='main', data={'ip_address': '192.0.2.1'},
                           options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    ap = MockConfigEntry(domain=DOMAIN, title='ap', data={'ip_address': '192.0.2.2', CONF_IS_AP_MODE: True},
                         options={'independent_ap_primary': main.entry_id, 'independent_ap_confirmed': True,
                                  'independent_ap_parent_alias': '02:00:00:00:00:20'})
    main.add_to_hass(hass)
    ap.add_to_hass(hass)
    mac = '02:00:00:00:00:30'
    router = '02:00:00:00:00:10'
    devices = dr.async_get(hass)
    host = devices.async_get_or_create(config_entry_id=main.entry_id, identifiers={(DOMAIN, router.lower())})
    client = devices.async_get_or_create(config_entry_id=main.entry_id, identifiers={(DOMAIN, mac.lower())},
                                          connections={(dr.CONNECTION_NETWORK_MAC, mac.lower())}, via_device_id=host.id)
    er.async_get(hass).async_get_or_create('device_tracker', DOMAIN, f'{DOMAIN}-{mac.lower()}',
                                          config_entry=main, device_id=client.id)
    manager = manager_for(hass, ap.entry_id)
    result = manager.overlay(hass, ap.entry_id, {'mac': mac, 'entry_id': ap.entry_id,
        'updater_entry_id': ap.entry_id, 'router_mac': '02:00:00:00:00:20', 'connection': 0})
    assert result['entry_id'] == main.entry_id
    assert result['updater_entry_id'] == main.entry_id
    assert result['router_mac'].lower() == router.lower()

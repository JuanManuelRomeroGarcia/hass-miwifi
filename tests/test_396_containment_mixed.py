"""A configured independent AP must not intercept clients of native Mesh."""
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.const import CONF_IS_AP_MODE, DOMAIN, UPDATER
from custom_components.miwifi.ownership_containment import manager_for
from tests.test_self_counted_clients import Mesh, Mode, Connection, client, cycle, node


async def test_mixed_topology_disables_group_and_routes_native_mesh_client(hass):
    main_entry = MockConfigEntry(domain=DOMAIN, title='main', data={'ip_address': '192.0.2.1'},
        options={'independent_parent_empty_direct': True, 'independent_no_native_mesh_confirmed': True})
    ap_entry = MockConfigEntry(domain=DOMAIN, title='independent',
        data={'ip_address': '192.0.2.2', CONF_IS_AP_MODE: True},
        options={'independent_ap_primary': main_entry.entry_id, 'independent_ap_confirmed': True,
                 'independent_ap_parent_alias': '02:00:00:00:00:20'})
    native_entry = MockConfigEntry(domain=DOMAIN, title='native', data={'ip_address': '192.0.2.3'})
    for entry in (main_entry, ap_entry, native_entry):
        entry.add_to_hass(hass)
    mesh = Mesh()
    main = mesh.add('192.0.2.1', '02:00:00:00:00:10', Mode.MESH)
    native = mesh.add('192.0.2.3', '02:00:00:00:00:30', Mode.MESH_NODE)
    main._entry_id, native._entry_id = main_entry.entry_id, native_entry.entry_id
    main.hass = native.hass = hass
    main.data['topo_graph'] = {'code': 0, 'graph': {'ip': '192.0.2.1',
                                'leafs': [{'ip': '192.0.2.3'}]}}
    hass.data.setdefault(DOMAIN, {})[main_entry.entry_id] = {UPDATER: main}
    hass.data[DOMAIN][native_entry.entry_id] = {UPDATER: native}
    mesh.cls._async_prepare_device_list.__globals__['manager_for'] = manager_for
    assert manager_for(hass, main_entry.entry_id) is None
    row = client(42, Connection.WIFI_2_4, parent='02:00:00:00:00:30')
    await cycle(main, [node('02:00:00:00:00:30', '192.0.2.3'), row])
    assert row['mac'] in native.devices

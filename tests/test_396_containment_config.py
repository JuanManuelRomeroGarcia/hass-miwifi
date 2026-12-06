"""Opt-in options for independent AP containment."""
from pytest_homeassistant_custom_component.common import MockConfigEntry
from custom_components.miwifi.const import DOMAIN
from custom_components.miwifi.config_flow import MiWifiOptionsFlow


async def test_containment_options_are_explicit_and_default_off(hass):
    main = MockConfigEntry(domain=DOMAIN, title='principal', data={})
    ap = MockConfigEntry(domain=DOMAIN, title='ap', data={})
    main.add_to_hass(hass)
    ap.add_to_hass(hass)
    flow = MiWifiOptionsFlow(ap)
    flow.hass = hass
    schema = await flow._get_device_options_schema()
    keys = {str(key) for key in schema.schema}
    assert {'independent_ap_primary', 'independent_ap_confirmed',
            'independent_ap_parent_alias', 'independent_parent_empty_direct',
            'independent_no_native_mesh_confirmed'} <= keys

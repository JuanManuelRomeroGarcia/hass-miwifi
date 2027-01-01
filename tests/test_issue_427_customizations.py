"""Preserve user customizations when the client registry drops a duplicate row."""
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er, label_registry as lr
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.device_tracker import _reparent_client_device
from custom_components.miwifi.helper import device_config_entry_ids

MAC = "02:00:00:00:04:27"

def _entry(hass, title):
    entry = MockConfigEntry(domain="miwifi", title=title)
    entry.add_to_hass(hass)
    return entry

def _device(devices, entry):
    return devices.async_get_or_create(config_entry_id=entry.entry_id, identifiers={("miwifi", MAC)}, name=MAC)

def _tracker(entities, entry, row):
    return entities.async_get_or_create("device_tracker", "miwifi", f"miwifi-{MAC}", config_entry=entry, device_id=row.id, original_name=MAC)

def _metadata(hass, suffix):
    area = ar.async_get(hass).async_create(f"Room {suffix}")
    label = lr.async_get(hass).async_create(f"Label {suffix}")
    return {"name_by_user": f"Phone {suffix}", "area_id": area.id, "labels": {label.label_id}}

async def test_pruned_row_customizations_survive(hass):
    old, new = _entry(hass, "Router A"), _entry(hass, "Router B")
    devices, entities = dr.async_get(hass), er.async_get(hass)
    named, target = _device(devices, old), _device(devices, new)
    assert named.id != target.id
    metadata = _metadata(hass, "A")
    devices.async_update_device(named.id, **metadata)
    tracker = _tracker(entities, new, target)
    assert _reparent_client_device(hass, MAC, new.entry_id)
    await hass.async_block_till_done()
    survivor = devices.async_get(target.id)
    assert devices.async_get(named.id) is None
    assert survivor is not None
    assert entities.async_get(tracker.entity_id).device_id == survivor.id
    assert device_config_entry_ids(survivor) == {new.entry_id}
    assert {key: getattr(survivor, key) for key in metadata} == metadata

async def test_survivor_customizations_take_precedence(hass):
    old, new = _entry(hass, "Router A"), _entry(hass, "Router B")
    devices, entities = dr.async_get(hass), er.async_get(hass)
    named, target = _device(devices, old), _device(devices, new)
    devices.async_update_device(named.id, **_metadata(hass, "A"))
    current = _metadata(hass, "B")
    devices.async_update_device(target.id, **current)
    tracker = _tracker(entities, new, target)
    assert _reparent_client_device(hass, MAC, new.entry_id)
    await hass.async_block_till_done()
    assert devices.async_get(named.id) is None
    survivor = devices.async_get(target.id)
    assert {key: getattr(survivor, key) for key in current} == current
    assert entities.async_get(tracker.entity_id).device_id == target.id

async def test_move_same_row_preserves_customizations(hass):
    old, new = _entry(hass, "Router A"), _entry(hass, "Router B")
    devices, entities = dr.async_get(hass), er.async_get(hass)
    named = _device(devices, old)
    metadata = _metadata(hass, "A")
    devices.async_update_device(named.id, **metadata)
    tracker = _tracker(entities, old, named)
    assert _reparent_client_device(hass, MAC, new.entry_id)
    await hass.async_block_till_done()
    survivor = devices.async_get(named.id)
    assert survivor is not None
    assert device_config_entry_ids(survivor) == {new.entry_id}
    assert entities.async_get(tracker.entity_id).device_id == named.id
    assert {key: getattr(survivor, key) for key in metadata} == metadata

async def test_conflicting_pruned_names_not_guessed(hass):
    old, new, third = _entry(hass, "Router A"), _entry(hass, "Router B"), _entry(hass, "Router C")
    devices, entities = dr.async_get(hass), er.async_get(hass)
    first, target, other = _device(devices, old), _device(devices, new), _device(devices, third)
    devices.async_update_device(first.id, name_by_user="First")
    devices.async_update_device(other.id, name_by_user="Other")
    _tracker(entities, new, target)
    assert _reparent_client_device(hass, MAC, new.entry_id)
    await hass.async_block_till_done()
    assert devices.async_get(first.id) is None
    assert devices.async_get(other.id) is None
    assert devices.async_get(target.id).name_by_user is None

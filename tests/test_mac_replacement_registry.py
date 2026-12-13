"""MAC replacement must read the device registry without the deprecated mapping API."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.mac_replacement import get_mac_replacement
from custom_components.miwifi.registry import all_devices

OLD = "02:00:00:00:00:31"


async def test_configure_reads_registry_clients_without_mapping_access(hass):
    """Saving the rules iterates the registry instead of calling `.values()`."""
    view = getattr(dr, "_DeprecatedDeviceRegistryItemsView", None)
    if view is None:
        pytest.skip("this core still returns a plain mapping")

    entry = MockConfigEntry(domain="miwifi")
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={("miwifi", OLD.lower())}, name="Watch"
    )
    er.async_get(hass).async_get_or_create(
        "device_tracker", "miwifi", f"miwifi-{OLD.lower()}",
        config_entry=entry, device_id=device.id, original_name="Watch",
    )

    with patch.object(view, "_report_deprecated_use", side_effect=AssertionError("mapping access")):
        await get_mac_replacement(hass).async_configure({"watch": ["Watch"]}, [])

    # The registry-only client was still found and associated by its name.
    assert OLD in get_mac_replacement(hass)._groups["watch"]["macs"]


def test_all_devices_accepts_both_registry_shapes() -> None:
    first, second = SimpleNamespace(id="a"), SimpleNamespace(id="b")

    # 2026.9+: iterating the view yields the entries.
    assert all_devices(SimpleNamespace(devices=[first, second])) == [first, second]

    # Older cores: a mapping, where iterating yields ids.
    rows = {"a": first, "b": second}
    legacy = SimpleNamespace(devices=rows, async_get=rows.get)
    assert all_devices(legacy) == [first, second]


@pytest.mark.parametrize("rules", [
    {"watch": ["Watch"]},
    {"watch": ["Watch"], "phone": ["Phone"]},
])
async def test_configure_ignores_malformed_identifiers(hass, rules):
    """#409: unrelated malformed identifiers cannot prevent saving MAC rules."""
    other = "02:00:00:00:00:32"
    devices = [
        SimpleNamespace(id="unrelated", name="Unrelated", identifiers={("other",)}),
        SimpleNamespace(id="watch", name="Watch", identifiers={
            ("miwifi", OLD.lower()), (), ("miwifi",),
            ("miwifi", other, "extra"), ("other", other),
            ("miwifi", "invalid"), "miwifi",
        }),
    ]
    trackers = [
        SimpleNamespace(platform="miwifi", domain="device_tracker",
                        unique_id=f"miwifi-{mac.lower()}", original_name="Watch")
        for mac in (OLD, other)
    ]

    def entries_for_device(registry, device_id, **kwargs):
        return trackers if device_id == "watch" else []

    manager = get_mac_replacement(hass)
    with (
        patch("custom_components.miwifi.mac_replacement.all_devices", return_value=devices),
        patch.object(er, "async_entries_for_device", side_effect=entries_for_device),
    ):
        await manager.async_configure(rules, [])

    expected = {"watch": {"names": ["watch"], "macs": [OLD]}}
    if "phone" in rules:
        expected["phone"] = {"names": ["phone"], "macs": []}
    assert manager._groups == expected
    assert await manager._store.async_load() == expected
    assert await manager.async_configuration() == {
        key: value["names"] for key, value in expected.items()
    }

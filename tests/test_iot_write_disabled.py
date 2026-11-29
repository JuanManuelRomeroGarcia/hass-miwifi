"""Unvalidated IoT configuration must remain read-only by default."""

import pytest

from custom_components.miwifi import iot_wifi
from custom_components.miwifi.iot_wifi import IotError
from tests.test_iot_wifi import iot


async def test_iot_write_disabled_for_rc01_even_with_valid_snapshot(iot, monkeypatch):
    monkeypatch.setattr(iot_wifi, "IOT_WRITES_VALIDATED", False)
    manager, updater, _ = iot
    snapshot = await manager.read()
    assert snapshot["writable"] is False
    with pytest.raises(IotError, match="unsupported"):
        await manager.write(snapshot["revision"], False, [
            {"ssid": "IoT 2G"}, {"ssid": "IoT 5G"}
        ])
    updater.luci.set_iot_wifi.assert_not_awaited()

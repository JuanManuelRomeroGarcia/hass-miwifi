"""Unvalidated IoT configuration must remain read-only by default."""

import pytest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from custom_components.miwifi.const import DOMAIN, UPDATER
from custom_components.miwifi.iot_wifi import IotError, manager


async def test_iot_write_disabled_for_rc01_even_with_valid_snapshot(hass):
    payload = {"code": 0, "advanceInfo": {"enable": 1, "wifi5mode": 1}, "basicInfo": [
        {"ssid": "IoT 2G", "encryption": "psk2", "password": "synthetic-key"},
        {"ssid": "IoT 5G", "encryption": "psk2", "password": "synthetic-key"},
    ]}
    api = SimpleNamespace(get=AsyncMock(return_value=payload), set_iot_wifi=AsyncMock())
    updater = SimpleNamespace(luci=api, data={"model": "rc01", "device_sw_version": "1.1.56",
        "topo_graph": {"graph": {"is_main": True}}})
    hass.data[DOMAIN] = {"selected": {UPDATER: updater}}
    iot_manager = manager(hass, "selected")
    snapshot = await iot_manager.read()
    assert snapshot["writable"] is False
    with pytest.raises(IotError, match="unsupported"):
        await iot_manager.write(snapshot["revision"], False, [
            {"ssid": "IoT 2G"}, {"ssid": "IoT 5G"}
        ])
    updater.luci.set_iot_wifi.assert_not_awaited()

"""Model-scoped radio diagnostics over the existing mobile network poll."""
from datetime import timedelta
from unittest.mock import AsyncMock, patch

import pytest

from homeassistant.components.sensor import SensorStateClass
from homeassistant.helpers.entity import EntityCategory
from homeassistant.util import dt as dt_util

from custom_components.miwifi.enum import Mode
from custom_components.miwifi.exceptions import LuciConnectionError
from custom_components.miwifi.sensor import _async_add_all_sensors_later
from tests.test_force_load_client_refresh import nodes


KEYS = ("mobile_rsrp_lte", "mobile_snr_lte", "mobile_rsrq_lte", "mobile_rsrq_5g")
UNKNOWN = dict.fromkeys(KEYS)
SAMPLE = {"linktype": "5G NSA", "rsrp": "-90.3", "snr": "18.0",
          "rsrq": "-9.1", "rsrq_5g": "-11.0", "rsrp_5g": "-61.0", "snr_5g": "18.0"}


@pytest.mark.parametrize(
    ("hardware", "expected"), [("CB0401V2", True), ("xiaomi.router.cb0401v2", True),
                                ("CB0401V3", False), ("RC06", False)],
)
async def test_radio_sensors_created_only_for_exact_hardware(hass, nodes, hardware, expected):
    updater = nodes("192.0.2.1", "02:00:00:00:00:01", Mode.DEFAULT)
    # A legacy, broad CPE profile must not enable the new entities.
    updater.data.update({"device_model": hardware, "cpe_profile": "CB0401V2"})
    entry = hass.config_entries.async_get_entry(updater.entry_id)
    entities = []
    with patch("custom_components.miwifi.sensor._device_sensors_enabled", return_value=False):
        await _async_add_all_sensors_later(hass, entry, entities.extend)
    sensors = {
        e.entity_description.key: e for e in entities
        if getattr(getattr(e, "entity_description", None), "key", None) in KEYS
    }
    assert set(sensors) == (set(KEYS) if expected else set())
    for key, sensor in sensors.items():
        assert sensor.state_class is SensorStateClass.MEASUREMENT
        assert sensor.entity_category is EntityCategory.DIAGNOSTIC
        assert sensor.native_unit_of_measurement == ("dBm" if key == KEYS[0] else "dB")
    if expected:
        # Keep the existing 5G RSRP/SNR entities.
        assert {"mobile_rsrp_5g", "mobile_snr_5g"} <= {
            getattr(getattr(e, "entity_description", None), "key", None) for e in entities
        }


async def test_radio_values_refresh_without_extra_calls_and_never_use_stale_samples(hass, nodes):
    updater = nodes("192.0.2.1", "02:00:00:00:00:01", Mode.DEFAULT)
    updater.data["device_model"] = "CB0401V2"
    updater._cpe_detect_next_try = dt_util.utcnow() + timedelta(hours=1)
    updater._sms_next_try = dt_util.utcnow() + timedelta(hours=1)
    updater.luci.get_mobile_net_info = AsyncMock(side_effect=[
        {"code": 0, "info": SAMPLE},
        {"code": "0", "info": {**SAMPLE, "linktype": "LTE", "rsrp": "-95", "snr": 0, "rsrq": "-10"}},
        {"code": 0, "info": {**SAMPLE, "linktype": "5G SA", "rsrq_5g": "-12.0"}},
        {"code": 0, "info": {**SAMPLE, "linktype": "5G NSA", "rsrp": "-", "snr": "nan",
                              "rsrq": True, "rsrq_5g": "Infinity"}},
        {"code": 1, "info": SAMPLE},
        {"code": 0, "info": SAMPLE},
        LuciConnectionError("synthetic transport failure"),
        {"code": 0, "info": SAMPLE},
    ])
    expected_good = dict(zip(KEYS, (-90.3, 18.0, -9.1, -11.0)))
    expected_lte = dict(zip(KEYS, (-95.0, 0.0, -10.0, None)))
    expected_sa = dict(zip(KEYS, (None, None, None, -12.0)))
    for expected in [expected_good, expected_lte, expected_sa, UNKNOWN, UNKNOWN, expected_good, UNKNOWN]:
        await updater._async_prepare_cpe_mobile(updater.data)
        assert {k: updater.data.get(k) for k in KEYS} == expected
        if expected is expected_good:
            assert updater.data["mobile_rsrp_5g"] == -61.0
            assert updater.data["mobile_snr_5g"] == 18.0
    await updater._async_prepare_cpe_mobile(updater.data)
    assert updater.luci.get_mobile_net_info.await_count == 7
    assert {k: updater.data.get(k) for k in KEYS} == UNKNOWN
    updater._cpe_mobile_next_try = dt_util.utcnow() - timedelta(seconds=1)
    await updater._async_prepare_cpe_mobile(updater.data)
    assert updater.luci.get_mobile_net_info.await_count == 8
    assert {k: updater.data.get(k) for k in KEYS} == expected_good

    entry = hass.config_entries.async_get_entry(updater.entry_id)
    entities = []
    with patch("custom_components.miwifi.sensor._device_sensors_enabled", return_value=False):
        await _async_add_all_sensors_later(hass, entry, entities.extend)
    values = {
        e.entity_description.key: e.native_value for e in entities
        if getattr(getattr(e, "entity_description", None), "key", None) in KEYS
    }
    assert values == expected_good
    assert updater.luci.get_mobile_net_info.await_count == 8

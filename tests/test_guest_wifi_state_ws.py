"""Expose guest operational status without changing configuration or writes."""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from homeassistant.components import websocket_api

from custom_components.miwifi.ws_api import websocket_get_wifis


@pytest.mark.parametrize("status", ["0", "1", 0, 1, None])
async def test_guest_operational_status_is_preserved(hass, hass_ws_client, status):
    guest = {"ifname": "wl14", "iftype": 3, "enabled": "1", "ssid": "Guest",
             "password": "synthetic-password"}
    if status is not None:
        guest["status"] = status
    radio = {"ifname": "wl1", "iftype": 1, "enabled": "1", "status": "0"}
    luci = SimpleNamespace(
        wifi_diag_detail_all=AsyncMock(return_value={"info": [guest, radio]}),
        wifi_detail_all=AsyncMock(return_value={"info": []}),
    )
    hass.data["miwifi"] = {"main": {"updater": SimpleNamespace(luci=luci, data={})}}
    websocket_api.async_register_command(hass, websocket_get_wifis)
    client = await hass_ws_client(hass)
    await client.send_json({"id": 1, "type": "miwifi/get_wifis", "hide_sensitive": True})
    result = await client.receive_json()
    assert result["success"]
    wifis = result["result"]["wifis"]
    assert wifis["guest"]["enabled"] is True
    assert wifis["guest"]["status"] == status
    assert wifis["guest"]["password"] is None
    assert wifis["2g"]["enabled"] is True
    assert wifis["2g"]["status"] == "0"

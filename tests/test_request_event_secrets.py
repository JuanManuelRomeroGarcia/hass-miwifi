"""The recorder stores the miwifi_luci event, so it must not carry credentials."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.miwifi.const import EVENT_LUCI
from custom_components.miwifi.services import MiWifiRequestServiceCall

SECRET = "synthetic&secret 1"
MODULE = "custom_components.miwifi.services"


async def request(data, response):
    """Call miwifi.request and return the event data and the router call."""
    luci = SimpleNamespace(get=AsyncMock(return_value=response))
    updater = SimpleNamespace(data={}, ip="192.0.2.1", _entry_id="entry", luci=luci)
    events = []
    hass = SimpleNamespace(bus=SimpleNamespace(async_fire=lambda name, value: events.append((name, value))))
    service = MiWifiRequestServiceCall(hass)
    with (
        patch.object(service, "get_updater", return_value=updater),
        patch(f"{MODULE}.dr.async_get"),
        patch(f"{MODULE}.device_registry_rows", return_value=[SimpleNamespace(id="router")]),
        patch(f"{MODULE}.device_config_entry_ids", return_value={"entry"}),
    ):
        await service.async_call_service(SimpleNamespace(data=data))
    (name, event), = events
    assert name == EVENT_LUCI
    return event, luci.get.await_args.args


@pytest.mark.parametrize("key", ["password", "pwd", "pppoe_passwd", "psk", "token", "username"])
async def test_response_credentials_are_masked(key):
    response = {"code": 0, "info": [{"ssid": "test", key: SECRET, "note": f"uses {SECRET}"}]}
    before = copy.deepcopy(response)
    event, _ = await request({"uri": "xqnetwork/wifi_detail_all"}, response)
    assert SECRET not in json.dumps(event)
    assert event["response"]["info"][0] == {"ssid": "test", key: "***", "note": "uses ***"}
    assert response == before


async def test_request_credentials_reach_the_router_but_not_the_event():
    body = {"wifiIndex": 1, "pwd": SECRET}
    event, sent = await request({"uri": "xqnetwork/set_wifi", "body": body}, {"code": 0})
    assert sent == ("xqnetwork/set_wifi", {"wifiIndex": 1, "pwd": SECRET})
    assert event["request"] == {"wifiIndex": 1, "pwd": "***"}


async def test_credentials_in_the_uri_are_masked():
    uri = "xqnetwork/set_wifi?wifiIndex=1&pwd=synthetic-secret"
    event, sent = await request({"uri": uri}, {"code": 0})
    assert sent[0] == uri
    assert event["uri"] == "xqnetwork/set_wifi?wifiIndex=1&pwd=***"


async def test_other_values_are_unchanged():
    response = {"code": 0, "status": 1, "password": "", "list": [{"mac": "00:00:00:00:00:02", "online": True}]}
    event, _ = await request({"uri": "misystem/led", "body": {"on": 1}}, response)
    assert event == {
        "device_id": "router", "type": "response", "uri": "misystem/led",
        "request": {"on": 1}, "response": response,
    }


@pytest.mark.parametrize(
    ("uri", "body", "secret"),
    [
        ("xqnetwork/set_wifi?wifiIndex=1&pwd=synthetic-secret", {}, "synthetic-secret"),
        ("xqnetwork/set_wan?username=synthetic-user", {}, "synthetic-user"),
        ("xqnetwork/set_wan?userName=synthetic%40user", {}, "synthetic@user"),
        ("xqnetwork/set_wan", {"username": "synthetic-user"}, "synthetic-user"),
        ("xqnetwork/set_wan", {"info": [{"password": SECRET}]}, SECRET),
        ("xqnetwork/set_wan", {"pwd": 12345678}, "12345678"),
    ],
)
async def test_request_credentials_echoed_in_the_answer_are_masked(uri, body, secret):
    """A firmware can repeat what it was sent under a key that says nothing."""
    response = {"code": 1523, "msg": f"cannot apply {secret} to wan", "info": {"tried": secret}}
    before = copy.deepcopy((body, response))
    event, sent = await request({"uri": uri, "body": body}, response)
    assert event["response"] == {"code": 1523, "msg": "cannot apply *** to wan", "info": {"tried": "***"}}
    assert secret not in json.dumps(event)
    assert "synthetic%40user" not in event["uri"]
    assert sent == (uri, body)
    assert (body, response) == before


async def test_answer_credentials_repeated_in_the_request_are_masked():
    event, _ = await request(
        {"uri": "misystem/echo?note=synthetic-secret", "body": {"note": "synthetic-secret"}},
        {"code": 0, "password": "synthetic-secret"},
    )
    assert "synthetic-secret" not in json.dumps(event)
    assert event["uri"] == "misystem/echo?note=***"


@pytest.mark.parametrize("key", ["username", "user_name", "pwd", "token"])
async def test_url_parameters_in_a_diagnostic_text_are_masked(key):
    """The credential appears only in the text, so no other field reveals it."""
    text = f"GET /api/set_wan?proto=pppoe&{key}=synthetic-value&mtu=1480 failed"
    event, _ = await request({"uri": "misystem/log"}, {"code": 0, "log": [text]})
    assert event["response"]["log"] == [f"GET /api/set_wan?proto=pppoe&{key}=***&mtu=1480 failed"]


async def test_a_session_token_in_the_uri_is_masked_in_the_answer():
    event, _ = await request(
        {"uri": ";stok=synthetic-token/api/misystem/status"}, {"code": 0, "msg": "synthetic-token expired"}
    )
    assert event["uri"] == ";stok=***/api/misystem/status"
    assert event["response"]["msg"] == "*** expired"


async def test_numbers_are_not_mistaken_for_credentials():
    """A flag under a credential key must not mask every equal number."""
    response = {"code": 0, "token": 1, "text": "1 of 1 online", "count": 1}
    event, _ = await request({"uri": "misystem/status", "body": {"key": 1}}, response)
    assert event["response"] == {"code": 0, "token": "***", "text": "1 of 1 online", "count": 1}


@pytest.mark.parametrize("secret", ["two words", 'quo"te', "it's", "<angle>", "ha#sh", "a=b"])
async def test_an_unescaped_credential_in_the_uri_is_masked_whole(secret):
    """What follows a character that should have been escaped is masked too."""
    uri = f"xqnetwork/set_wifi?wifiIndex=1&pwd={secret}&on=1"
    event, sent = await request({"uri": uri}, {"code": 0, "msg": f"set pwd={secret}, {uri}"})
    assert sent[0] == uri
    assert event["uri"] == "xqnetwork/set_wifi?wifiIndex=1&pwd=***&on=1"
    assert event["response"]["msg"] == "set pwd=***, xqnetwork/set_wifi?wifiIndex=1&pwd=***&on=1"


@pytest.mark.parametrize("sent_as", [12345678, "12345678"])
async def test_a_credential_repeated_as_a_number_is_masked(sent_as):
    response = {"code": 0, "tried": 12345678, "list": [12345678, 12345679], "on": True}
    event, _ = await request({"uri": "xqnetwork/set_wifi", "body": {"pwd": sent_as}}, response)
    assert event["response"] == {"code": 0, "tried": "***", "list": ["***", 12345679], "on": True}

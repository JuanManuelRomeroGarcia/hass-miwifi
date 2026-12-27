"""The options form must not hand out the stored router password."""

from unittest.mock import AsyncMock, patch

import pytest
import voluptuous as vol
from homeassistant import data_entry_flow
from homeassistant.const import CONF_IP_ADDRESS, CONF_PASSWORD
from httpx import codes
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.miwifi.const import DOMAIN

STORED = "stored-secret"
VERIFY = "custom_components.miwifi.config_flow.async_verify_access"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


async def open_form(hass, in_options=False):
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={CONF_IP_ADDRESS: "192.0.2.1", CONF_PASSWORD: "older" if in_options else STORED},
        options={CONF_PASSWORD: STORED} if in_options else {},
    )
    entry.add_to_hass(hass)
    menu = await hass.config_entries.options.async_init(entry.entry_id)
    form = await hass.config_entries.options.async_configure(
        menu["flow_id"], {"next_step_id": "device_settings"})
    return entry, form


def sent(form):
    """Return every default and suggestion the frontend gets with the form."""
    values = []
    for key in form["data_schema"].schema:
        if key.default is not vol.UNDEFINED:
            values.append(key.default())
        values.append((key.description or {}).get("suggested_value"))
    return values


@pytest.mark.parametrize("in_options", [False, True])
async def test_the_form_does_not_contain_the_password(hass, in_options):
    _, form = await open_form(hass, in_options)
    assert STORED not in sent(form)
    assert "192.0.2.1" in sent(form)


@pytest.mark.parametrize("in_options", [False, True])
@pytest.mark.parametrize("typed", [{}, {CONF_PASSWORD: ""}])
async def test_an_empty_password_keeps_the_stored_one(hass, typed, in_options):
    entry, form = await open_form(hass, in_options)
    with patch(VERIFY, AsyncMock(return_value=(codes.OK, ""))) as verify:
        result = await hass.config_entries.options.async_configure(form["flow_id"], typed)
    assert result["type"] == data_entry_flow.FlowResultType.CREATE_ENTRY
    assert verify.await_args.args[2] == STORED
    assert entry.options[CONF_PASSWORD] == STORED


async def test_a_typed_password_replaces_the_stored_one(hass):
    entry, form = await open_form(hass)
    with patch(VERIFY, AsyncMock(return_value=(codes.OK, ""))) as verify:
        await hass.config_entries.options.async_configure(form["flow_id"], {CONF_PASSWORD: "new"})
    assert verify.await_args.args[2] == "new"
    assert entry.options[CONF_PASSWORD] == "new"


@pytest.mark.parametrize("typed", [{}, {CONF_PASSWORD: "typed"}])
@pytest.mark.parametrize("reason", ["rejected", "timing"])
async def test_a_rejected_form_shows_only_what_was_typed(hass, typed, reason):
    entry, form = await open_form(hass)
    values = {**typed, **({"stay_online": 1} if reason == "timing" else {})}
    with patch(VERIFY, AsyncMock(return_value=(codes.FORBIDDEN, "Invalid password"))):
        result = await hass.config_entries.options.async_configure(form["flow_id"], values)
    assert result["type"] == data_entry_flow.FlowResultType.FORM
    assert result["errors"]
    assert STORED not in sent(result)
    assert ("typed" in sent(result)) == bool(typed)
    assert CONF_PASSWORD not in entry.options


async def test_a_new_address_keeps_the_stored_password(hass):
    """A router that moved to another address needs no password typed again."""
    entry, form = await open_form(hass)
    with patch(VERIFY, AsyncMock(return_value=(codes.OK, ""))) as verify:
        await hass.config_entries.options.async_configure(form["flow_id"], {CONF_IP_ADDRESS: "192.0.2.2"})
    assert verify.await_args.args[1:3] == ("192.0.2.2", STORED)
    assert (entry.options[CONF_IP_ADDRESS], entry.options[CONF_PASSWORD]) == ("192.0.2.2", STORED)

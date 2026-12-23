"""The scheduler must not run a wider policy before safety validation."""

from tests.test_auto_purge_schedule import _pending, _persistent_store, _rome
from tests.test_global_device_options import _entry, _open, _save_global, _defaults
from custom_components.miwifi.const import CONF_AUTO_PURGE_ONLY_RANDOMIZED
from custom_components.miwifi.helper import get_global_auto_purge, set_global_auto_purge
from homeassistant import data_entry_flow
from homeassistant.helpers.translation import async_get_translations
import pytest


async def test_all_macs_policy_is_saved_but_scheduled_purge_is_blocked():
    store = _pending(inactive_days=1, only_randomized=False)
    with _persistent_store(store) as env:
        await env.setup(_rome(19, 9))
        await env.kicks[0][1]()
        env.hass.services.async_call.assert_not_awaited()
        assert store["only_randomized"] is False
        assert store["inactive_days"] == 1
        assert store["every_days"] == 7
        assert store["last_ok"] is False
        assert "safety validation" in store["last_error"]
        assert store["next_due"]


async def test_paused_policy_stays_blocked_after_restart_and_resumes_when_restricted():
    store = _pending(inactive_days=1, only_randomized=False)
    with _persistent_store(store) as env:
        await env.setup(_rome(19, 9))
        await env.kicks[0][1]()
        await env.setup(_rome(20, 9))
        assert len(env.kicks) == 1
        env.hass.services.async_call.assert_not_awaited()
        assert store["only_randomized"] is False
        store["only_randomized"] = True
        await env.setup(_rome(27, 9))
        await env.kicks[-1][1]()
        env.hass.services.async_call.assert_awaited_once()
        assert env.hass.services.async_call.await_args.args[2]["only_randomized"] is True


async def test_all_mac_option_hidden_for_safe_configuration(hass):
    form = await _open(hass, _entry(hass), "global_settings")
    assert CONF_AUTO_PURGE_ONLY_RANDOMIZED not in _defaults(form)


async def test_existing_paused_configuration_can_be_preserved_and_resumed(hass):
    config = _entry(hass)
    await set_global_auto_purge(hass, only_randomized=False)
    form = await _open(hass, config, "global_settings")
    assert _defaults(form)[CONF_AUTO_PURGE_ONLY_RANDOMIZED] is False
    result = await _save_global(hass, config)
    assert result["type"] == data_entry_flow.FlowResultType.CREATE_ENTRY
    assert (await get_global_auto_purge(hass))["only_randomized"] is False
    await _save_global(hass, config, **{CONF_AUTO_PURGE_ONLY_RANDOMIZED: True})
    assert (await get_global_auto_purge(hass))["only_randomized"] is True


@pytest.mark.parametrize("language", ["en", "es", "de", "fr", "pt-BR", "ru", "tr", "zh-Hans"])
async def test_global_form_has_translated_safety_message(hass, language):
    translations = await async_get_translations(hass, language, "options", {"miwifi"})
    prefix = "component.miwifi.options.step.global_settings."
    assert translations[prefix + "description"]
    assert translations[prefix + "data.auto_purge_only_randomized"]

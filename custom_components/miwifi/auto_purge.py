"""Auto-purge helper functions."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta, time as dtime
from typing import Any, Dict

from homeassistant.core import HomeAssistant
from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers.event import async_track_point_in_time, async_call_later
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from . import const as C

_LOGGER = logging.getLogger(__name__)

DOMAIN = C.DOMAIN
STORAGE_VERSION = C.STORAGE_VERSION

CONF_AUTO_PURGE_EVERY_DAYS = getattr(C, "CONF_AUTO_PURGE_EVERY_DAYS", "auto_purge_every_days")
DEFAULT_AUTO_PURGE_EVERY_DAYS = getattr(C, "DEFAULT_AUTO_PURGE_EVERY_DAYS", 1)

CONF_AUTO_PURGE_AT = getattr(C, "CONF_AUTO_PURGE_AT", "auto_purge_at")
DEFAULT_AUTO_PURGE_AT = getattr(C, "DEFAULT_AUTO_PURGE_AT", "04:10")

STORE_AUTO_PURGE = getattr(C, "STORE_AUTO_PURGE", "auto_purge.json")

AUTO_PURGE_UNSUB = "_auto_purge_global_unsub"
AUTO_PURGE_FIRST = "_auto_purge_global_first"
AUTO_PURGE_PRIME = "_auto_purge_prime"
AUTO_PURGE_OWNER = "_auto_purge_owner"  


def _store(hass: HomeAssistant) -> Store:
    return Store(hass, STORAGE_VERSION, f"{DOMAIN}/{STORE_AUTO_PURGE}")


def _parse_hhmm(v: str) -> dtime:
    """Accept 'HH:MM' o 'HH:MM:SS'."""
    try:
        parts = str(v).split(":")
        hh = int(parts[0])
        mm = int(parts[1]) if len(parts) > 1 else 0
        ss = int(parts[2]) if len(parts) > 2 else 0
        return dtime(hour=hh, minute=mm, second=ss)
    except Exception:
        hh, mm = DEFAULT_AUTO_PURGE_AT.split(":")[0:2]
        return dtime(hour=int(hh), minute=int(mm), second=0)


def _next_run(now, at: dtime, every_days: int):
    if every_days < 1:
        every_days = 1
    cand = now.replace(hour=at.hour, minute=at.minute, second=at.second, microsecond=0)
    if cand <= now:
        cand += timedelta(days=every_days)
    return cand


def _kept_deadline(stored: Dict[str, Any], now, at: dtime, every_days: int):
    """Return the stored next_due if it is still the deadline to honour.

    A setup (restart, reload, options save) used to recompute the deadline
    from now, which pushes it `every_days` ahead each time: an instance that
    restarts more often than that never reaches it. The stored deadline is
    kept only while it is one this schedule could have produced; anything
    else is recomputed.

    `next_due_for` records the schedule the deadline was computed for. The
    top-level `every_days`/`at` cannot tell: the options flow overwrites them
    before the reload that brings us here.

    A store written before `next_due_for` existed has no record. Its deadline
    is still kept when it passes the checks below (ahead, within one period,
    on the local time of `at`); recomputing it would postpone the purge one
    last time on the first restart after an upgrade. If the frequency changed
    just before that restart, the kept deadline follows the old spacing once,
    and the window check still keeps it within one period of the new one.
    """

    due_for = stored.get("next_due_for")
    if due_for is not None:
        if not isinstance(due_for, dict) or due_for.get("at") is None:
            return None
        try:
            if int(due_for.get("every_days")) != every_days:
                return None
        except (TypeError, ValueError):
            return None
        if _parse_hhmm(due_for["at"]) != at:
            return None

    try:
        due = dt_util.parse_datetime(str(stored.get("next_due") or ""))
    except Exception:
        return None
    # A naive value cannot be ordered against an aware now.
    if due is None or due.tzinfo is None:
        return None

    # Past: overdue, the kickoff handles it. Further ahead than one period
    # (plus a DST hour): the clock moved back or the value is bogus.
    if not now < due <= now + timedelta(days=every_days, hours=1):
        return None

    # A deadline set in another time zone lands at the wrong local hour.
    local = dt_util.as_local(due)
    if (local.hour, local.minute, local.second) != (at.hour, at.minute, at.second):
        return None

    return due


async def _load(hass: HomeAssistant) -> Dict[str, Any]:
    return await _store(hass).async_load() or {}


async def _save(hass: HomeAssistant, data: Dict[str, Any]) -> None:
    await _store(hass).async_save(data)


def cancel_auto_purge(hass: HomeAssistant, entry_id: str | None = None) -> None:
    """Cancels scheduled tasks; clears owner if matched."""
    data = hass.data.setdefault(DOMAIN, {})
    pending = data.pop(AUTO_PURGE_PRIME, None)
    if pending:
        task = pending.get("task")
        if isinstance(task, asyncio.Task) and task is not asyncio.current_task():
            task.cancel()
    for key in (AUTO_PURGE_UNSUB, AUTO_PURGE_FIRST):
        unsub = data.pop(key, None)
        if callable(unsub):
            try:
                unsub()
            except Exception:
                pass
    if entry_id and data.get(AUTO_PURGE_OWNER) == entry_id:
        data.pop(AUTO_PURGE_OWNER, None)


def schedule_auto_purge(hass: HomeAssistant, entry: ConfigEntry, kickoff: bool = True) -> None:
    """
    GLOBAL Scheduler (single). ALWAYS reads the GLOBAL configuration from the store:
    - every_days: frequency (N)
    - at: time "HH:MM" or "HH:MM:SS"

    IMPORTANT FIX:
    - Avoid running purge on every HA restart/reload.
    - The previous implementation executed a "kickoff" 60s after startup with apply=True.
    """

    data = hass.data.setdefault(DOMAIN, {})
    owner_id = data.get(AUTO_PURGE_OWNER)
    if owner_id and owner_id != entry.entry_id and (
        data.get(AUTO_PURGE_UNSUB) or data.get(AUTO_PURGE_PRIME)
    ):
        # Ya hay otro dueño con scheduler activo -> no reprogramar
        return

    cancel_auto_purge(hass, entry_id=owner_id)
    data[AUTO_PURGE_OWNER] = entry.entry_id
    # Reserve ownership before yielding to storage: another entry can finish
    # setup before _prime arms its first timer.
    reservation = {"task": None}
    data[AUTO_PURGE_PRIME] = reservation

    async def _current_cfg() -> tuple[dtime, int, str]:
        """Lee hora/frecuencia del store global (con defaults).

        `every_days == 0` means the scheduled purge is off, so the value has to
        survive the read. `or DEFAULT` treated it as missing and handed back the
        default instead, which turned "never" into "every day" - the opposite of
        what the user asked for, on a job that deletes registry rows unattended.
        """

        s = await _load(hass)
        at_str = str(s.get("at") or DEFAULT_AUTO_PURGE_AT)

        raw = s.get("every_days")
        try:
            every_days = DEFAULT_AUTO_PURGE_EVERY_DAYS if raw is None else int(raw)
        except (TypeError, ValueError):
            every_days = DEFAULT_AUTO_PURGE_EVERY_DAYS
        if every_days < 0:
            every_days = DEFAULT_AUTO_PURGE_EVERY_DAYS

        return _parse_hhmm(at_str), every_days, at_str

    def _parse_iso(dt_str: str | None):
        if not dt_str:
            return None
        try:
            return dt_util.parse_datetime(dt_str)
        except Exception:
            return None

    async def _job(_now=None):
        # The startup kickoff and the regular deadline share this job. Cancel
        # the pending deadline before replacing it, otherwise a kickoff leaves
        # a second scheduled purge whose cancellation handle is lost.
        cancel_auto_purge(hass)
        # 1) Reprogramar siguiente ejecución
        now = dt_util.now()
        at_time, every_days, at_str = await _current_cfg()

        # Turned off while a run was already pending: do not purge, and do not
        # queue another one.
        if every_days == 0:
            _LOGGER.debug(
                "[MiWiFi] Scheduled purge is disabled (every_days=0); nothing scheduled"
            )
            return

        next_dt = _next_run(now, at_time, every_days)
        data[AUTO_PURGE_UNSUB] = async_track_point_in_time(hass, _job, next_dt)

        # 2) Llamar al servicio de purga (ejecución normal programada)
        #
        # This runs unattended with apply=True and nobody reads a preview first.
        # Keep the existing randomized-only policy unless the administrator
        # explicitly opts in to stable-MAC cleanup in global settings. A stable
        # MAC can return, and its tracker may carry history worth preserving.
        #
        # Never purge clients with unknown activity age unattended: a restart
        # can leave restored trackers undatable even while a Mesh node still
        # serves them. The manual service can preview these cases separately.
        policy = await _load(hass)
        try:
            inactive_days = int(policy.get("inactive_days", every_days))
        except (TypeError, ValueError):
            inactive_days = every_days
        if not 1 <= inactive_days <= 3650:
            inactive_days = max(1, min(3650, every_days))
        only_randomized = policy.get("only_randomized", True)
        if not isinstance(only_randomized, bool):
            only_randomized = True

        params = {
            "days": inactive_days,
            "only_randomized": only_randomized,
            "include_orphans": True,
            "include_orphans_without_age": False,
            "verbose": False,
            "apply": True,
        }

        ok = True
        error = None
        try:
            # Nota: async_call devuelve None; el servicio debe gestionar notificación/resultado internamente.
            await hass.services.async_call(DOMAIN, "purge_inactive_devices", params, blocking=True)
        except Exception as err:
            # Nobody watches this run. Without the reason the history only
            # says `ok: false`, and an error that repeats on every run (as the
            # identifier unpacking of #313 did) goes unnoticed.
            ok = False
            error = f"{type(err).__name__}: {err}"[:200]
            _LOGGER.exception("[MiWiFi] Scheduled purge failed")

        # 3) Guardar histórico en el store
        sdata = await _load(hass)
        hist = (sdata.get("history") or [])[-29:]
        run = {"at": now.isoformat(), "ok": bool(ok)}
        if error:
            run["error"] = error
        hist.append(run)

        sdata.update(
            {
                "last_run": now.isoformat(),
                "last_ok": bool(ok),
                "last_error": error,
                "last_params": params,
                "next_due": next_dt.isoformat(),
                "next_due_for": {"every_days": every_days, "at": at_str},
                "every_days": every_days,
                "at": at_str,
                "owner": entry.entry_id,
                "history": hist,
            }
        )
        await _save(hass, sdata)

    async def _prime():
        # Programa la próxima ejecución según configuración
        at_time, every_days, at_str = await _current_cfg()
        now = dt_util.now()

        if every_days == 0:
            s0 = await _load(hass)
            s0.update(
                {
                    "next_due": None,
                    "next_due_for": None,
                    "every_days": 0,
                    "at": at_str,
                    "owner": entry.entry_id,
                }
            )
            await _save(hass, s0)
            _LOGGER.debug(
                "[MiWiFi] Scheduled purge is disabled (every_days=0); no run scheduled"
            )
            return

        # Keep a pending deadline across setups; recomputing it from now on
        # every restart postponed the purge indefinitely.
        first = _kept_deadline(await _load(hass), now, at_time, every_days)
        kept = first is not None
        if first is None:
            first = _next_run(now, at_time, every_days)
        data[AUTO_PURGE_UNSUB] = async_track_point_in_time(hass, _job, first)
        _LOGGER.debug(
            "[MiWiFi] Scheduled purge armed for %s (%s deadline)",
            first.isoformat(),
            "kept" if kept else "new",
        )

        # Kickoff seguro:
        # - SOLO si kickoff=True
        # - y si nunca se ha ejecutado (last_run ausente) o está vencido (next_due <= now)
        # - y NUNCA ejecuta en cada reinicio si ya hay last_run reciente
        if kickoff:
            s = await _load(hass)
            last_run = _parse_iso(s.get("last_run"))
            next_due = _parse_iso(s.get("next_due"))

            should_kick = False
            if last_run is None:
                should_kick = True
            elif next_due is not None and next_due <= now:
                should_kick = True

            # Además, si la última ejecución fue “hoy” (o dentro de la ventana), no kick.
            if last_run is not None:
                try:
                    if (now - last_run) < timedelta(hours=12):
                        should_kick = False
                except Exception:
                    pass

            if should_kick:
                # Ejecuta una sola vez, diferida, sin depender del restart continuo
                data[AUTO_PURGE_FIRST] = async_call_later(hass, 60, _job)

        # Persistimos configuración actual para visibilidad
        s2 = await _load(hass)
        s2.update(
            {
                "next_due": first.isoformat(),
                "next_due_for": {"every_days": every_days, "at": at_str},
                "every_days": every_days,
                "at": at_str,
                "owner": entry.entry_id,
            }
        )
        await _save(hass, s2)

    async def _start():
        try:
            if data.get(AUTO_PURGE_PRIME) is reservation:
                await _prime()
        finally:
            if data.get(AUTO_PURGE_PRIME) is reservation:
                data.pop(AUTO_PURGE_PRIME, None)

    reservation["task"] = hass.async_create_task(_start())

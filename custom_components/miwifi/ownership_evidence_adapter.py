"""Adapt observations to the ownership arbiter without modifying the updater.

The caller supplies independently verified authority and relation information.
This module does not infer a topology or make historical observations live.
"""
from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
from typing import Mapping

from .client_ownership import (
    Decision, Evidence, OwnershipStatus, ParentKind, Relation, arbitrate, classify_parent,
)


class ObservationKind(Enum):
    CENSUS = 'census'
    WIFI = 'wifi'
    RESTORED = 'restored'


class ParentState(Enum):
    ABSENT = 'absent'
    NULL = 'null'
    EMPTY = 'empty'
    RECOGNIZED = 'recognized'
    UNKNOWN = 'unknown'
    INVALID = 'invalid'


@dataclass(frozen=True)
class AdaptedObservation:
    """Detached original payload, source kind and arbiter-compatible evidence."""
    kind: ObservationKind
    raw: dict
    parent_state: ParentState
    original_connection: object
    evidence: Evidence


def _parent_state(present: bool, value: object, relation: Relation | None) -> ParentState:
    if present and value is None:
        return ParentState.NULL
    kind = classify_parent(present, value, relation).kind
    return {
        ParentKind.ABSENT: ParentState.ABSENT,
        ParentKind.EMPTY: ParentState.EMPTY,
        ParentKind.INVALID: ParentState.INVALID,
        ParentKind.UNKNOWN: ParentState.UNKNOWN,
        ParentKind.VALID: ParentState.RECOGNIZED,
    }[kind]


def adapt_observation(
    row: Mapping, *, kind: ObservationKind, source: str, client: str,
    received_at: float, scan_interval: float, timeout: float,
    source_loaded: bool, census_valid: bool, client_active: bool,
    principal_authoritative: bool, empty_parent_direct: bool,
    connection: object, relation: Relation | None,
) -> AdaptedObservation:
    """Capture the original fields and translate existing, explicit context.

    Source validity, activity and the meaning of an empty parent are supplied
    by the caller; none is inferred from a router model, mode or connection.
    """
    if not isinstance(kind, ObservationKind):
        raise ValueError('unknown observation kind')
    if not isinstance(row, Mapping):
        raise TypeError('observation must be a mapping')
    raw = deepcopy(dict(row))
    present = 'parent' in raw
    value = deepcopy(raw['parent']) if present else None
    direct_census = kind is ObservationKind.CENSUS
    evidence = Evidence(
        client=client, source=source, parent_present=present, parent=value,
        connection=None if connection is None else str(connection),
        received_at=received_at, scan_interval=scan_interval, timeout=timeout,
        source_loaded=source_loaded, census_valid=census_valid and direct_census,
        client_active=client_active,
        principal_authoritative=principal_authoritative and direct_census,
        empty_parent_direct=empty_parent_direct and direct_census,
    )
    return AdaptedObservation(kind, raw, _parent_state(present, value, relation),
                              deepcopy(connection), evidence)


def decide_observation(previous: Decision | None, observation: AdaptedObservation,
                       relation: Relation | None, *, now: float,
                       loaded_sources: set[str] | None = None) -> Decision:
    """Filter census evidence for confirmed or verified-direct provisional use.

    In particular, do not let an unrecognized or missing parent result in the
    existing arbiter's provisional assignment to the reporting router. A later
    integrator must handle presence separately; no client is removed here.
    Classification is repeated against the current relation to avoid trusting
    an alias which was removed after the observation was adapted.
    """
    ev = observation.evidence
    if previous and previous.client and previous.client != ev.client:
        raise ValueError('ownership decisions must be evaluated per client')
    state = _parent_state(ev.parent_present, ev.parent, relation)
    authoritative = (observation.kind is ObservationKind.CENSUS and relation is not None
                     and relation.valid and ev.source == relation.principal
                     and ev.principal_authoritative)
    eligible = authoritative and (
        state is ParentState.RECOGNIZED
        or (state is ParentState.EMPTY and ev.empty_parent_direct)
    )
    # A directly verified empty parent can provide a local provisional start,
    # without inferring any relationship or displacing an existing owner.
    provisional = (observation.kind is ObservationKind.CENSUS
                   and state is ParentState.EMPTY and ev.empty_parent_direct
                   and not authoritative)
    if provisional and previous and previous.status is OwnershipStatus.INDETERMINATE:
        if previous.last_owner is None and previous.last_connection is None:
            previous = None
    return arbitrate(previous, ev if eligible or provisional else None, relation, now=now,
                     loaded_sources=loaded_sources)

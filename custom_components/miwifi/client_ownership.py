"""Pure client-ownership decisions, deliberately independent of the updater.

Callers are responsible for validating relationships and source semantics.
All times are monotonic seconds in the same process, not router timestamps.
"""
from dataclasses import dataclass
from enum import Enum
import math
import re
from typing import Mapping


class OwnershipStatus(Enum):
    CONFIRMED = 'confirmed'
    PROVISIONAL = 'provisional'
    INDETERMINATE = 'indeterminate'


class ParentKind(Enum):
    EMPTY = 'empty'
    ABSENT = 'absent'
    INVALID = 'invalid'
    UNKNOWN = 'unknown'
    VALID = 'valid'


@dataclass(frozen=True)
class Relation:
    """Caller-verified principal and its recognized subordinate aliases."""
    principal: str
    aliases: Mapping[str, str]
    valid: bool


@dataclass(frozen=True)
class Parent:
    kind: ParentKind
    owner: str | None = None


@dataclass(frozen=True)
class Evidence:
    """One observation of one client, with caller-verified source properties."""
    client: str
    source: str
    parent_present: bool
    parent: object
    connection: str | None
    received_at: float
    scan_interval: float
    timeout: float
    source_loaded: bool
    census_valid: bool
    client_active: bool
    principal_authoritative: bool
    empty_parent_direct: bool


@dataclass(frozen=True)
class Decision:
    status: OwnershipStatus
    owner: str | None = None
    connection: str | None = None
    source: str | None = None
    client: str | None = None
    received_at: float | None = None
    ttl: float | None = None
    last_owner: str | None = None
    last_connection: str | None = None


_MAC = re.compile(r'^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$')


def classify_parent(present: bool, value: object, relation: Relation | None) -> Parent:
    """Keep absent, invalid, empty, unrecognized and known parent distinct."""
    if not present:
        return Parent(ParentKind.ABSENT)
    if not isinstance(value, str):
        return Parent(ParentKind.INVALID)
    mac = value.strip().upper()
    if not mac:
        return Parent(ParentKind.EMPTY)
    if not _MAC.fullmatch(mac):
        return Parent(ParentKind.INVALID)
    if relation and relation.valid:
        for alias, owner in relation.aliases.items():
            if isinstance(alias, str) and alias.strip().upper() == mac and owner:
                return Parent(ParentKind.VALID, owner)
    return Parent(ParentKind.UNKNOWN)


def _fresh(at: float | None, ttl: float | None, now: float) -> bool:
    return (at is not None and ttl is not None and math.isfinite(at)
            and math.isfinite(ttl) and math.isfinite(now) and 0 <= now - at <= ttl)


def arbitrate(previous: Decision | None, observation: Evidence | None,
              relation: Relation | None, *, now: float,
              loaded_sources: set[str] | None = None) -> Decision:
    """Select a snapshot without mutating input, registry, tracker, or counters.

    ``loaded_sources`` must be supplied by an integrator to invalidate an
    unloaded source; None means the caller has not supplied that information.
    A relation is trusted only while the caller marks it valid. No assumptions
    about radio type, router model, force-load or AP mode enter this function.
    """
    if previous and observation and previous.client and previous.client != observation.client:
        raise ValueError('ownership decisions must be evaluated per client')
    relation_valid = bool(relation and relation.valid and relation.principal)
    previous_live = bool(
        previous and previous.status is not OwnershipStatus.INDETERMINATE
        and _fresh(previous.received_at, previous.ttl, now)
        and (loaded_sources is None or previous.source in loaded_sources)
        and (previous.status is not OwnershipStatus.CONFIRMED
             or (relation_valid and previous.source == relation.principal
                 and (previous.owner == relation.principal or previous.owner in relation.aliases.values())))
    )
    current = previous if previous_live else Decision(
        OwnershipStatus.INDETERMINATE,
        client=previous.client if previous else (observation.client if observation else None),
        last_owner=(previous.owner or previous.last_owner) if previous else None,
        last_connection=(previous.connection or previous.last_connection) if previous else None,
    )
    if observation is None:
        return current
    if (not observation.client or not observation.source or not observation.source_loaded
            or not observation.census_valid or not observation.client_active
            or (loaded_sources is not None and observation.source not in loaded_sources)
            or not math.isfinite(observation.scan_interval)
            or not math.isfinite(observation.timeout)
            or observation.scan_interval <= 0 or observation.timeout < 0):
        return current
    ttl = max(60, 3 * observation.scan_interval + observation.timeout)
    if not _fresh(observation.received_at, ttl, now):
        return current
    if previous_live and observation.received_at < previous.received_at:
        return current

    authoritative = (relation_valid and observation.source == relation.principal
                     and observation.principal_authoritative)
    if authoritative:
        parent = classify_parent(observation.parent_present, observation.parent, relation)
        if parent.kind is ParentKind.VALID and parent.owner != relation.principal:
            owner = parent.owner
        elif parent.kind is ParentKind.EMPTY and observation.empty_parent_direct:
            owner = relation.principal
        else:
            return current
        return Decision(OwnershipStatus.CONFIRMED, owner, observation.connection,
                        observation.source, observation.client, observation.received_at, ttl)

    # An ambiguous observation cannot replace or renew a live owner, nor
    # promote itself when an earlier decision has expired or been invalidated.
    if previous is not None:
        return current
    return Decision(OwnershipStatus.PROVISIONAL, observation.source, observation.connection,
                    observation.source, observation.client, observation.received_at, ttl)

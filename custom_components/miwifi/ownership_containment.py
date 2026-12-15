"""Experimental containment for explicitly confirmed independent AP groups.

No group is enabled by default. The explicit configuration is experimental
and requires independent-AP and parent semantics to be confirmed.
"""
from time import monotonic
from math import nextafter, inf

from .client_ownership import OwnershipStatus, Relation, arbitrate
from .const import ATTR_DEVICE_MAC_ADDRESS, CONF_IS_AP_MODE, DOMAIN
from .enum import Connection
from .ownership_evidence_adapter import ObservationKind, adapt_observation, decide_observation


def _entry_ip(entry):
    value = entry.options.get('ip_address', entry.data.get('ip_address'))
    return value.strip() if isinstance(value, str) else ''


def _empty_children(node, key):
    # Missing and explicitly empty arrays are allowed; malformed data is not.
    return key not in node or node[key] == []


def _matches_declared_ap_graph(graph, main_ip, ap_ips):
    """Recognize only the narrow, explicitly enrolled wired-AP pilot shape.

    This is not a general classifier for Mesh or for mode 2. A matching
    graph is compatible with the operator's independent-AP assertion, not
    independent proof of physical topology. Unknown or extra nodes veto it.
    """
    if (graph.get('ip') != main_ip or graph.get('is_main') is not True
            or str(graph.get('mode')) != '0' or graph.get('assoc') is not None
            or not _empty_children(graph, 'nodes')):
        return False
    leaves = graph.get('leafs')
    if not isinstance(leaves, list) or not leaves:
        return False
    seen = set()
    for leaf in leaves:
        if not isinstance(leaf, dict):
            return False
        address = leaf.get('ip')
        if (not isinstance(address, str) or address not in ap_ips
                or address in seen or str(leaf.get('mode')) != '2'
                or leaf.get('link_type') != 'unknown'
                or str(leaf.get('internet')) != '0'
                or leaf.get('assoc') is not None
                or leaf.get('is_main', False) is not False
                or not _empty_children(leaf, 'leafs')
                or not _empty_children(leaf, 'nodes')):
            return False
        seen.add(address)
    # A partial or differently enrolled group is not the observed pilot shape.
    return seen == ap_ips


def _positive_mesh_relation(hass, principal, subordinates):
    """Veto contradictory or unclassified relations involving the group."""
    main_ip = _entry_ip(principal)
    ap_ips = {_entry_ip(entry) for entry in subordinates}
    valid_ips = (bool(main_ip) and '' not in ap_ips and main_ip not in ap_ips
                 and len(ap_ips) == len(subordinates))
    member_ips = {main_ip, *ap_ips} - {''}
    if not valid_ips:
        # Preserve the historical behavior for a wholly missing address, but
        # do not grant the new graph exception with incomplete identities.
        ap_ips = set()
    if not member_ips:
        return False
    member_ids = {principal.entry_id, *(entry.entry_id for entry in subordinates)}
    for source_id, value in hass.data.get(DOMAIN, {}).items():
        updater = value.get('updater') if isinstance(value, dict) else None
        data = getattr(updater, 'data', None)
        topology = data.get('topo_graph') if isinstance(data, dict) else None
        if not isinstance(topology, dict) or topology.get('code', 0) != 0:
            continue
        graph = topology.get('graph')
        if not isinstance(graph, dict):
            continue
        ips, pending, visited = set(), [graph], set()
        has_children = False
        native_role = False
        while pending:
            node = pending.pop()
            if not isinstance(node, dict) or id(node) in visited:
                continue
            visited.add(id(node))
            address = node.get('ip')
            if isinstance(address, str) and address:
                ips.add(address)
                if address in member_ips and str(node.get('mode')) in ('3', '8', '9'):
                    native_role = True
            for key in ('leafs', 'nodes'):
                children = node.get(key)
                if not _empty_children(node, key):
                    has_children = True
                if isinstance(children, list):
                    pending.extend(children)
        if not member_ips & ips:
            continue
        if native_role:
            return True
        if len(ips) > 1 or has_children:
            if (valid_ips and source_id in member_ids
                    and _matches_declared_ap_graph(graph, main_ip, ap_ips)):
                continue
            return True
    return False


def configured_group(hass):
    entries = hass.config_entries.async_entries(DOMAIN)
    by_id = {entry.entry_id: entry for entry in entries}
    groups = {}
    for entry in entries:
        options = entry.options
        principal = options.get('independent_ap_primary')
        alias = options.get('independent_ap_parent_alias')
        if not (principal in by_id and principal != entry.entry_id
                and options.get('independent_ap_confirmed') is True
                and entry.options.get(CONF_IS_AP_MODE, entry.data.get(CONF_IS_AP_MODE)) is True
                and by_id[principal].options.get('independent_parent_empty_direct') is True
                and by_id[principal].options.get('independent_no_native_mesh_confirmed') is True
                and isinstance(alias, str)):
            continue
        alias = alias.strip().upper()
        if len(alias) != 17 or len(alias.split(':')) != 6:
            continue
        try:
            if any(len(part) != 2 or int(part, 16) < 0 for part in alias.split(':')):
                continue
        except ValueError:
            continue
        if principal in groups and groups[principal] is None:
            continue
        aliases = groups.setdefault(principal, {})
        if alias in aliases and aliases[alias] != entry.entry_id:
            groups[principal] = None
            continue
        aliases[alias] = entry.entry_id
    groups = {principal: aliases for principal, aliases in groups.items() if aliases}
    conflicts = set()
    for principal, aliases in groups.items():
        members = {principal, *aliases.values()}
        for other, other_aliases in groups.items():
            if other != principal and members & {other, *other_aliases.values()}:
                conflicts.update((principal, other))
    groups = {principal: aliases for principal, aliases in groups.items()
              if principal not in conflicts}
    # Evaluate the complete group only after resolving explicit enrollment
    # and conflicts. A per-AP check cannot recognize the multi-AP graph.
    groups = {principal: aliases for principal, aliases in groups.items()
              if not _positive_mesh_relation(
                  hass, by_id[principal],
                  [by_id[entry_id] for entry_id in aliases.values()])}
    return groups


def manager_for(hass, entry_id):
    groups = configured_group(hass)
    domain = hass.data.setdefault(DOMAIN, {})
    managers = domain.setdefault('_experimental_containment', {})
    for principal, old in list(managers.items()):
        aliases = groups.get(principal)
        if not aliases or old.fingerprint != (principal, tuple(sorted(aliases.items()))):
            clients = set(old.hosts) | set(old.decisions)
            old.invalidate()
            del managers[principal]
            _mark_unconfirmed(hass, {principal, *old.aliases.values()}, clients)
    matches = [(main, aliases) for main, aliases in groups.items()
               if entry_id == main or entry_id in aliases.values()]
    if len(matches) != 1:
        return None
    main, aliases = matches[0]
    fingerprint = (main, tuple(sorted(aliases.items())))
    manager = managers.get(main)
    if manager is None or manager.fingerprint != fingerprint:
        manager = managers[main] = Containment(main, aliases, fingerprint)
    return manager


_NO_SIGNAL = (None, None, None)


def _notify_signal(hass, clients):
    """Refresh signal sensors between coordinator polls."""
    from homeassistant.core import HomeAssistant
    from homeassistant.helpers.dispatcher import async_dispatcher_send

    if isinstance(hass, HomeAssistant):
        for mac in clients:
            async_dispatcher_send(hass, f'{DOMAIN}_signal_{mac}')


def _mark_unconfirmed(hass, members, clients, *, signal_only=False):
    changes = dict.fromkeys(('signal', 'signal_unit', 'signal_source'))
    if not signal_only:
        changes['association_confirmed'] = False
    domain = hass.data.get(DOMAIN, {})
    for value in domain.values():
        updater = value.get('updater') if isinstance(value, dict) else None
        if getattr(updater, '_entry_id', None) not in members:
            continue
        for row in (getattr(updater, 'devices', {}) or {}).values():
            if isinstance(row, dict) and str(row.get('mac', '')).upper() in clients and row.get('_independent_containment'):
                row.update(changes)
    for row in domain.get('devices_cache', {}).values():
        if (isinstance(row, dict) and row.get('entry_id') in members
                and str(row.get('mac', '')).upper() in clients and row.get('_independent_containment')):
            row.update(changes)
    for tracker in domain.get('device_tracker_entities', {}).values():
        row = getattr(tracker, '_device', {})
        if (row.get('entry_id') in members and str(row.get('mac', '')).upper() in clients
                and row.get('_independent_containment') and row.get('association_confirmed')):
            tracker._device = {**row, **changes}
            tracker.async_write_ha_state()
    _notify_signal(hass, clients)


def invalidate_entry(hass, entry_id):
    """Forget confirmed evidence when any participating entry is unloaded."""
    domain = hass.data.get(DOMAIN, {})
    managers = domain.get('_experimental_containment', {})
    for principal, manager in list(managers.items()):
        if entry_id not in {principal, *manager.aliases.values()}:
            continue
        clients = set(manager.hosts) | set(manager.decisions)
        manager.invalidate()
        del managers[principal]
        members = {principal, *manager.aliases.values()}
        _mark_unconfirmed(hass, members, clients)


def _registered_host(hass, mac, members):
    """Use an existing tracker's platform and device link before first poll."""
    from homeassistant.helpers import device_registry as dr, entity_registry as er

    try:
        entities = er.async_get(hass)
        entity_id = entities.async_get_entity_id('device_tracker', DOMAIN, f'{DOMAIN}-{mac.lower()}')
        entity = entities.async_get(entity_id) if entity_id else None
        if not entity or entity.config_entry_id not in members or not entity.device_id:
            return None
        devices = dr.async_get(hass)
        client = devices.async_get(entity.device_id)
        if not client or ((DOMAIN, mac.lower()) not in client.identifiers
                          and (dr.CONNECTION_NETWORK_MAC, mac.lower()) not in client.connections):
            return None
        host_mac = None
        parent = devices.async_get(client.via_device_id) if client.via_device_id else None
        if parent and getattr(parent, 'config_entry_id', None) == entity.config_entry_id:
            identifiers = {value.upper() for domain, value in parent.identifiers
                           if domain == DOMAIN and isinstance(value, str) and len(value) == 17}
            if len(identifiers) == 1:
                host_mac = next(iter(identifiers))
        return {'entry_id': entity.config_entry_id,
                'updater_entry_id': entity.config_entry_id, 'router_mac': host_mac}
    except (AttributeError, KeyError, TypeError):
        # Standalone banks do not initialize HA's registries.
        return None


class Containment:
    def __init__(self, principal, aliases, fingerprint):
        self.principal = principal
        self.aliases = aliases
        self.fingerprint = fingerprint
        self.decisions = {}
        self.signals = {}
        self.ap_deadlines = {}
        self.last_ap_radio = {}
        self.hosts = {}
        self.sequence = 0
        self.purge_generation = 0
        self.last = {}
        self.main_mac = None
        self.source_instance = None
        self.owner_instances = {}
        self.expiry_timer = None

    def begin(self, updater):
        self.sequence += 1
        return self.sequence, updater, self.purge_generation

    def should_intercept(self, hass, source, mac, parent):
        """Intercept only a fresh principal decision for this group's AP."""
        owner = self.aliases.get(parent)
        decision = self.decisions.get(mac)
        if (source != self.principal or not owner or not decision
                or decision.status is not OwnershipStatus.CONFIRMED
                or decision.owner != owner):
            return False
        domain = hass.data.get(DOMAIN, {})
        principal = domain.get(self.principal, {}).get('updater')
        target = domain.get(owner, {}).get('updater')
        if principal is not self.source_instance or target is None or target is not self.owner_instances.get(mac):
            return False
        return arbitrate(decision, None, Relation(self.principal, self.aliases, True),
                         now=monotonic()).status is OwnershipStatus.CONFIRMED

    def purge(self, macs):
        self.purge_generation += 1
        for mac in macs:
            key = mac.strip().upper()
            self.decisions.pop(key, None)
            self.signals.pop(key, None)
            self.ap_deadlines.pop(key, None)
            self.hosts.pop(key, None)
            self.last.pop(key, None)
            self.owner_instances.pop(key, None)

    def invalidate(self):
        if self.expiry_timer is not None:
            self.expiry_timer.cancel()
            self.expiry_timer = None
        self.purge_generation += 1
        self.decisions.clear()
        self.signals.clear()
        self.ap_deadlines.clear()
        self.last_ap_radio.clear()
        self.last.clear()
        self.source_instance = None
        self.owner_instances.clear()

    def schedule_expiry(self, hass):
        """Publish expiry at the existing TTL boundary without another census."""
        if self.expiry_timer is not None:
            self.expiry_timer.cancel()
            self.expiry_timer = None
        loop = getattr(hass, 'loop', None)
        deadlines = [decision.received_at + decision.ttl for decision in self.decisions.values()
                     if decision.status is OwnershipStatus.CONFIRMED]
        deadlines.extend(self.ap_deadlines.values())
        if loop is None or not deadlines:
            return
        deadline = nextafter(min(deadlines), inf)
        self.expiry_timer = loop.call_later(max(0, deadline - monotonic()), self._expire, hass)

    def _expire(self, hass):
        self.expiry_timer = None
        now = monotonic()
        expired = set()
        relation = Relation(self.principal, self.aliases, True)
        for mac, decision in list(self.decisions.items()):
            current = arbitrate(decision, None, relation, now=now)
            if decision.status is OwnershipStatus.CONFIRMED and current.status is OwnershipStatus.INDETERMINATE:
                self.decisions[mac] = current
                self.signals.pop(mac, None)
                self.ap_deadlines.pop(mac, None)
                self.owner_instances.pop(mac, None)
                expired.add(mac)
        if expired:
            _mark_unconfirmed(hass, {self.principal, *self.aliases.values()}, expired)
        self._clear_ap_radio(hass, {mac for mac, end in self.ap_deadlines.items() if now > end})
        self.schedule_expiry(hass)

    def _clear_ap_radio(self, hass, clients):
        if not clients:
            return
        for mac in clients:
            self.ap_deadlines.pop(mac, None)
            self.signals[mac] = _NO_SIGNAL
        _mark_unconfirmed(hass, {self.principal, *self.aliases.values()}, clients, signal_only=True)

    def observe(self, updater, ticket, response):
        current = updater.hass.data.get(DOMAIN, {}).get(updater._entry_id, {}).get('updater')
        if (ticket[1] is not updater or ticket[2] != self.purge_generation
                or current is not updater or updater._entry_id != self.principal):
            return
        if (not isinstance(response, dict) or response.get('code', 0) != 0
                or not isinstance(response.get('list'), list)):
            return
        if self.source_instance is not None and self.source_instance is not updater:
            clients = set(self.hosts) | set(self.decisions)
            self.invalidate()
            _mark_unconfirmed(updater.hass, {self.principal, *self.aliases.values()}, clients)
        self.source_instance = updater
        self.main_mac = (updater.data or {}).get(ATTR_DEVICE_MAC_ADDRESS) or self.main_mac
        relation = Relation(self.principal, self.aliases, True)
        now = monotonic()
        missing = {mac for mac in self.signals if self.last.get(mac, 0) <= ticket[0]}
        for row in response.get('list', []):
            if not isinstance(row, dict) or str(row.get('isap') or '0') != '0':
                continue
            mac = str(row.get('mac') or '').strip().upper()
            ips = row.get('ip') if isinstance(row.get('ip'), list) else []
            active = any(isinstance(ip, dict) and str(ip.get('active')) == '1'
                         for ip in ips)
            if not mac or not active or ticket[0] < self.last.get(mac, 0):
                continue
            observation = adapt_observation(
                row, kind=ObservationKind.CENSUS, source=updater._entry_id, client=mac,
                received_at=now, scan_interval=updater._scan_interval, timeout=updater.timeout,
                source_loaded=True, census_valid=True, client_active=True,
                principal_authoritative=True, empty_parent_direct=True,
                connection=updater._resolve_connection(row), relation=relation)
            previous = self.decisions.get(mac)
            previous_target = self.owner_instances.get(mac)
            decision = decide_observation(previous, observation, relation, now=now)
            if decision.status is OwnershipStatus.CONFIRMED and decision.owner != self.principal:
                target = updater.hass.data.get(DOMAIN, {}).get(decision.owner, {}).get('updater')
                if target is None or (decision is previous and target is not self.owner_instances.get(mac)):
                    decision = arbitrate(decision, None, Relation(self.principal, self.aliases, False), now=now)
                    self.owner_instances.pop(mac, None)
                else:
                    self.owner_instances[mac] = target
            else:
                self.owner_instances.pop(mac, None)
            self.decisions[mac] = decision
            # Only independent AP quality outlives its census. A fresh
            # association must never extend the radio measurement's TTL.
            if (decision is not previous and decision.status is OwnershipStatus.CONFIRMED
                    and decision.connection not in (None, str(Connection.LAN))
                    and str(row.get('online', 1)) == '1'):
                missing.discard(mac)
                if mac not in self.ap_deadlines:
                    self.signals[mac] = _NO_SIGNAL
                elif (now > self.ap_deadlines[mac] or previous.owner != decision.owner
                      or previous.connection != decision.connection
                      or previous_target is not self.owner_instances.get(mac)):
                    self._clear_ap_radio(updater.hass, {mac})
            if previous and previous.status is OwnershipStatus.CONFIRMED and decision.status is OwnershipStatus.INDETERMINATE:
                _mark_unconfirmed(updater.hass, {self.principal, *self.aliases.values()}, {mac})
            self.last[mac] = ticket[0]
        if missing:
            for mac in missing:
                self.signals.pop(mac, None)
                self.ap_deadlines.pop(mac, None)
            _mark_unconfirmed(updater.hass, {self.principal, *self.aliases.values()},
                              missing, signal_only=True)
        self.schedule_expiry(updater.hass)

    def record_signal(self, updater, ticket, mac, rssi, quality):
        """Only live reads can supply metrics, never restored or replayed rows."""
        decision = self.decisions.get(mac)
        if (mac not in self.signals or ticket[1] is not updater or ticket[2] != self.purge_generation
                or ticket[0] < self.last[mac] or decision.status is not OwnershipStatus.CONFIRMED):
            return
        principal = updater is self.source_instance and ticket[0] == self.last[mac]
        owner = updater is self.owner_instances.get(mac, self.source_instance)
        if rssi is not None and (principal or owner):
            self.ap_deadlines.pop(mac, None)
            self.signals[mac] = (rssi, 'dBm', 'misystem/device_list')
        elif owner and self.signals[mac][1] != 'dBm':
            try:
                value = int(str(quality))
            except ValueError:
                return
            if 0 <= value <= 100:
                self.signals[mac] = (value, '%', 'wifi_connect_devices')
                if decision.owner != self.principal:
                    self.ap_deadlines[mac] = monotonic() + decision.ttl

    def publish_ap_radio(self, updater, ticket, radio):
        """Publish live radio metrics without changing client ownership."""
        hass = updater.hass
        domain = hass.data.get(DOMAIN, {})
        source = updater._entry_id
        if (source == self.principal
                or source not in self.aliases.values()
                or ticket[1] is not updater or ticket[2] != self.purge_generation
                or ticket[0] <= self.last_ap_radio.get(source, 0)
                or manager_for(hass, source) is not self
                or domain.get(source, {}).get('updater') is not updater
                or domain.get(self.principal, {}).get('updater') is not self.source_instance):
            return

        self.last_ap_radio[source] = ticket[0]
        members = {self.principal, *self.aliases.values()}
        relation = Relation(self.principal, self.aliases, True)
        updates = {}

        for mac, quality in radio.items():
            decision = self.decisions.get(mac)
            if (not decision or decision.owner != source
                    or self.owner_instances.get(mac) is not updater
                    or arbitrate(decision, None, relation, now=monotonic()).status
                    is not OwnershipStatus.CONFIRMED):
                continue

            previous = self.signals.get(mac)
            self.record_signal(updater, ticket, mac, None, quality)
            current = self.signals.get(mac)
            if current is not None and current != previous:
                updates[mac] = dict(zip(
                    ('signal', 'signal_unit', 'signal_source'), current))

        # An identical live reading also refreshes the deadline.
        self.schedule_expiry(hass)
        if not updates:
            return

        def update_row(row):
            if (not isinstance(row, dict)
                    or not row.get('_independent_containment')
                    or not row.get('association_confirmed')
                    or row.get('entry_id') not in members
                    or row.get('observed_entry_id') != source):
                return False
            changes = updates.get(str(row.get('mac', '')).upper())
            if not changes:
                return False
            row.update(changes)
            return True

        for value in domain.values():
            target = value.get('updater') if isinstance(value, dict) else None
            if getattr(target, '_entry_id', None) in members:
                for row in (getattr(target, 'devices', {}) or {}).values():
                    update_row(row)

        for row in domain.get('devices_cache', {}).values():
            update_row(row)

        for tracker in domain.get('device_tracker_entities', {}).values():
            row = dict(getattr(tracker, '_device', {}) or {})
            if update_row(row):
                tracker._device = row
                tracker.async_write_ha_state()
        _notify_signal(hass, updates)

    def overlay(self, hass, source, row):
        current = hass.data.get(DOMAIN, {}).get(self.principal, {}).get('updater')
        if self.source_instance is not None and current is not self.source_instance:
            clients = set(self.hosts) | set(self.decisions)
            self.invalidate()
            _mark_unconfirmed(hass, {self.principal, *self.aliases.values()}, clients)
        mac = str(row.get('mac') or '').strip().upper()
        decision = self.decisions.get(mac)
        if (decision and decision.status is OwnershipStatus.CONFIRMED
                and decision.owner != self.principal
                and hass.data.get(DOMAIN, {}).get(decision.owner, {}).get('updater') is not self.owner_instances.get(mac)):
            decision = arbitrate(decision, None, Relation(self.principal, self.aliases, False), now=monotonic())
            self.decisions[mac] = decision
            _mark_unconfirmed(hass, {self.principal, *self.aliases.values()}, {mac})
        members = {self.principal, *self.aliases.values()}
        if source not in members:
            return row
        domain = hass.data.get(DOMAIN, {})
        tracker = domain.get('device_tracker_entities', {}).get(f'{DOMAIN}-{mac.lower()}')
        existing = getattr(tracker, '_device', None) or domain.get('devices_cache', {}).get(mac)
        host = self.hosts.get(mac)
        if host is None:
            registered = _registered_host(hass, mac, members) if tracker is None else None
            base = existing if isinstance(existing, dict) and existing.get('entry_id') in members else row
            host = registered or {key: base.get(key) for key in ('entry_id', 'updater_entry_id', 'router_mac')}
            self.hosts[mac] = host
        row.update(host)
        # A second node can first see the client after the host has already
        # cleared is_restored. Its new local row still belongs to the same tracker.
        if (existing and existing.get('_independent_containment')
                and existing.get('entry_id') == host['entry_id'] and existing.get('first_seen')):
            row['first_seen'] = existing['first_seen']
        if decision:
            previous = decision
            decision = arbitrate(decision, None, Relation(self.principal, self.aliases, True), now=monotonic())
            self.decisions[mac] = decision
            if previous.status is OwnershipStatus.CONFIRMED and decision.status is OwnershipStatus.INDETERMINATE:
                _mark_unconfirmed(hass, {self.principal, *self.aliases.values()}, {mac})
        if decision and decision.status is OwnershipStatus.CONFIRMED:
            try:
                row['connection'] = Connection(int(decision.connection))
            except (KeyError, TypeError, ValueError):
                row['connection'] = decision.connection
            row['observed_router_mac'] = (self.main_mac if decision.owner == self.principal else
                                          next((alias for alias, owner in self.aliases.items()
                                                if owner == decision.owner), None))
            row['observed_entry_id'] = decision.owner
            row['association_confirmed'] = True
        else:
            row['connection'] = existing.get('connection') if isinstance(existing, dict) and existing.get('_independent_containment') else row.get('connection')
            row['observed_router_mac'] = existing.get('observed_router_mac') if isinstance(existing, dict) and existing.get('_independent_containment') else None
            row['observed_entry_id'] = existing.get('observed_entry_id') if isinstance(existing, dict) and existing.get('_independent_containment') else None
            row['association_confirmed'] = False
        if not row['association_confirmed']:
            self.signals.pop(mac, None)
            self.ap_deadlines.pop(mac, None)
        elif mac in self.ap_deadlines and monotonic() > self.ap_deadlines[mac]:
            self._clear_ap_radio(hass, {mac})
        row['signal'], row['signal_unit'], row['signal_source'] = self.signals.get(mac, _NO_SIGNAL)

        row['_independent_containment'] = True
        return row

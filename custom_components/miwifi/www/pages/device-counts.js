// sensor.py assigns both unique IDs from the same config entry. HA may
// rename either entity_id. Cache only the association, never the state.
const registryCache = new WeakMap();

// These keys are the sensor description keys from sensor.py / const.py.
const COUNTER_FIELDS = new Map([
  ["devices", "total"],
  ["devices_lan", "lan"],
  ["devices_2_4", "g24"],
  ["devices_5_0", "g5"],
  ["devices_5_0_game", "gaming"],
  ["devices_iot", "iot"],
  ["devices_guest", "guest"],
]);

async function loadCounters(hass) {
  const rows = await hass.callWS({ type: "config/entity_registry/list" });
  const sensors = rows.filter(row => row.platform === "miwifi" &&
    row.config_entry_id && row.entity_id.startsWith("sensor."));
  const counters = new Map();
  const links = new Map();
  for (const row of sensors) {
    const entry = row.config_entry_id;
    const prefix = `${entry}-`;
    if (!row.unique_id?.startsWith(prefix)) continue;
    const field = COUNTER_FIELDS.get(row.unique_id.slice(prefix.length));
    if (!field) continue;
    if (!counters.has(entry)) counters.set(entry, new Map());
    const fields = counters.get(entry);
    fields.set(field, fields.has(field) ? null : row.entity_id);
  }
  for (const row of sensors) {
    const entry = row.config_entry_id;
    if (row.unique_id === `${entry}_topology_graph` && counters.has(entry)) {
      links.set(row.entity_id, counters.get(entry));
    }
  }
  return links;
}

export async function deviceCountDetails(hass) {
  let links;
  try {
    let pending = registryCache.get(hass.entities);
    if (!pending) {
      pending = loadCounters(hass);
      if (hass.entities) registryCache.set(hass.entities, pending);
    }
    links = await pending;
  } catch {
    registryCache.delete(hass.entities);
    return new Map();
  }
  const counts = new Map();
  for (const [topology, entities] of links) {
    const fields = {};
    for (const [field, id] of entities) {
      const state = id && hass.states[id];
      if (!state) continue;
      const value = state.state;
      fields[field] = /^\d+$/.test(value) ? value : null;
    }
    counts.set(topology, fields);
  }
  return counts;
}

export async function deviceCounts(hass) {
  const totals = new Map();
  for (const [topology, counts] of await deviceCountDetails(hass)) {
    if (counts.total != null) totals.set(topology, counts.total);
  }
  return totals;
}

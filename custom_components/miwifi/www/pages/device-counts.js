// sensor.py assigns both unique IDs from the same config entry. HA may
// rename either entity_id. Cache only the association, never the state.
const registryCache = new WeakMap();

async function loadCounters(hass) {
  const rows = await hass.callWS({ type: "config/entity_registry/list" });
  const sensors = rows.filter(row => row.platform === "miwifi" &&
    row.config_entry_id && row.entity_id.startsWith("sensor."));
  const totals = new Map();
  const links = new Map();
  for (const row of sensors) {
    const entry = row.config_entry_id;
    if (row.unique_id === `${entry}-devices`) {
      totals.set(entry, totals.has(entry) ? null : row.entity_id);
    }
  }
  for (const row of sensors) {
    const entry = row.config_entry_id;
    if (row.unique_id === `${entry}_topology_graph`) {
      links.set(row.entity_id, totals.get(entry));
    }
  }
  return links;
}

export async function deviceCounts(hass) {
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
  for (const [topology, id] of links) {
    const value = id && hass.states[id]?.state;
    if (/^\d+$/.test(value)) counts.set(topology, value);
  }
  return counts;
}

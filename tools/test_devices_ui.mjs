// Actual component behavior, with browser/HA I/O replaced by small doubles.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const path = "custom_components/miwifi/www/components/miwifi-device-cards.js";
const source = fs.readFileSync(path, "utf8").replace(/^import .*;\r?\n/gm, "");
const saved = new Map();
const context = vm.createContext({
  LitElement: class { requestUpdate() {} disconnectedCallback() {} }, html: (strings, ...values) => ({ strings, values }), css: () => "",
  localize: key => key, customElements: { define() {} }, Intl,
  localStorage: { getItem: key => saved.get(key) ?? null, setItem: (key, value) => saved.set(key, value) },
  console: { warn() {}, error() {} },
});
vm.runInContext(source + "\nglobalThis.Panel = MiWiFiDeviceCards;", context);
const panel = new context.Panel();
panel.hass = { language: "en", user: { is_admin: true } };
const topo = { routersByMac: {} };
const device = (name, ip, signal, state = "home") => ({
  entity_id: `device_tracker.miwifi_${ip.split('.').at(-1)}`, state,
  attributes: { friendly_name: name, ip, mac: "02:00:00:00:00:01", signal, connection: "5G", connected_via_router_name: "Living room" },
});
const devices = [device("Client 10", "192.0.2.10", 10), device("Client 2", "192.0.2.2", 90), device("Offline", "192.0.2.3", null, "unavailable")];
assert.deepEqual(Array.from(panel._visibleDevices(devices, topo), d => d.attributes.friendly_name), ["Client 2", "Client 10", "Offline"]);
panel._sortBy("ip");
assert.deepEqual(Array.from(panel._visibleDevices(devices, topo), d => d.attributes.ip), ["192.0.2.2", "192.0.2.3", "192.0.2.10"]);
panel._sortBy("ip");
assert.equal(panel._visibleDevices(devices, topo)[0].attributes.ip, "192.0.2.10");
devices[0].attributes.up_speed = "900 KB/s";
devices[1].attributes.up_speed = "1 MB/s";
panel._sortBy("up");
assert.equal(panel._visibleDevices(devices.slice(0, 2), topo)[0], devices[0]);
panel._search = "LIVING";
assert.equal(panel._visibleDevices(devices, topo).length, 3);
panel._search = "not present";
assert.equal(panel._visibleDevices(devices, topo).length, 0);
panel._setView("table"); panel._setColumn("mac", true); panel._setColumn("ip", false);
panel._setColumn("name", false);
assert.ok(panel._columns.includes("name"));
const restored = new context.Panel();
assert.equal(restored._view, "table");
assert.ok(restored._columns.includes("mac"));
assert.ok(!restored._columns.includes("ip"));
assert.equal(restored._search, ""); // Names, addresses and search text are never persisted.
assert.ok(![...saved.values()].some(value => value.includes("Living") || value.includes("192.0.2")));
assert.equal(panel._cellValue(devices[2], "state", topo), "status_unavailable");
devices[0].attributes.connected_via_router_device_mac = "02:00:00:00:00:AA";
devices[0].attributes.router_mac = "02:00:00:00:00:BB";
assert.equal(panel._getViaMac(devices[0]), "02:00:00:00:00:aa");
saved.set("miwifi.device-view.v1", "not json");
assert.equal(new context.Panel()._view, "cards");
context.localStorage.getItem = () => { throw Error("blocked"); };
context.localStorage.setItem = () => { throw Error("blocked"); };
const blocked = new context.Panel(); blocked._setView("table");
assert.equal(blocked._view, "table");
let calls = 0, release;
panel.hass.callService = () => { calls++; return new Promise(resolve => { release = resolve; }); };
const pending = panel._toggleWAN(devices[0], true);
await panel._toggleWAN(devices[0], true);
assert.equal(calls, 1);
devices[0].attributes.internet_blocked = true;
panel.hass.states = { [devices[0].entity_id]: devices[0] };
release(); await pending;
panel.hass.user.is_admin = false;
await panel._toggleWAN(devices[0], true);
assert.equal(calls, 1);
panel.hass.user.is_admin = true;
panel.hass.callService = async () => { throw Error("private backend detail"); };
await panel._toggleWAN(devices[0], true);
assert.equal(panel._wanError, "devices_wan_error");
assert.equal(panel._wanPending.size, 0);
const keys = [...source.matchAll(/localize\("(devices_[a-z_]+)"\)/g)].map(match => match[1]);
for (const language of ["en", "es", "de", "fr", "pt-BR", "ru", "tr", "zh-Hans"]) {
  const translations = JSON.parse(fs.readFileSync(`custom_components/miwifi/www/translations/${language}.json`, "utf8"));
  for (const key of [...keys, "devices_column_node", "devices_column_connection", "devices_column_upload", "devices_column_download"]) assert.ok(translations[key], `${language}: ${key}`);
}
const enriched = device("Metrics", "192.0.2.50", -43);
enriched.attributes.signal_unit = "dBm";
enriched.attributes.link_tx_rate = 2401;
enriched.attributes.link_rx_rate = 0;
enriched.attributes.wifi_protocol = "Wi-Fi 6(802.11ax)";
assert.equal(panel._cellValue(enriched, "signal", topo), "-43 dBm");
assert.equal(panel._cellValue(enriched, "link_tx_rate", topo), "2401 Mbps");
assert.equal(panel._cellValue(enriched, "link_rx_rate", topo), "0 Mbps");
assert.equal(panel._cellValue(enriched, "wifi_protocol", topo), "Wi-Fi 6(802.11ax)");
enriched.attributes.connection = "Lan";
for (const key of ["signal", "wifi_protocol", "link_tx_rate", "link_rx_rate"]) assert.equal(panel._cellValue(enriched, key, topo), "—");
const cardOutput = JSON.stringify(panel._renderCard(enriched, topo, {}));
for (const value of ["signal_quality", "wifi_protocol", "link_tx_rate", "link_rx_rate", "2401 Mbps"]) assert.ok(!cardOutput.includes(value));
enriched.attributes.connection = "5G";
enriched.attributes.signal = "";
enriched.attributes.link_tx_rate = null;
assert.equal(panel._cellValue(enriched, "signal", topo), "—");
assert.equal(panel._cellValue(enriched, "link_tx_rate", topo), "—");
for (const language of ["en", "es", "de", "fr", "pt-BR", "ru", "tr", "zh-Hans"]) {
  const t = JSON.parse(fs.readFileSync(`custom_components/miwifi/www/translations/${language}.json`, "utf8"));
  for (const key of ["wifi_protocol", "link_tx_rate", "link_rx_rate"]) assert.ok(t[key]);
}
const ws = [];
panel.hass.callWS = async message => {
  ws.push(message);
  return message.type === "config/entity_registry/get"
    ? { device_id: "device-1", original_name: "02:00:00:00:00:01" }
    : { entity_entry: { original_name: "02:00:00:00:00:01" } };
};
const named = device("02:00:00:00:00:01", "192.0.2.60", 50);
panel._renaming = named.entity_id;
await panel._rename(named, "  Kitchen TV ");
assert.deepEqual(ws.map(message => message.type),
  ["config/entity_registry/get", "config/entity_registry/update", "config/device_registry/update"]);
assert.equal(ws[1].name, "Kitchen TV");
assert.equal(ws[2].device_id, "device-1");
assert.equal(ws[2].name_by_user, "Kitchen TV");
assert.equal(panel._cellValue(named, "name", topo), "Kitchen TV"); // Shown before HA pushes the new state.
assert.equal(panel._renaming, null);
named.attributes.friendly_name = "Renamed elsewhere";
assert.equal(panel._cellValue(named, "name", topo), "Renamed elsewhere"); // Newer HA state wins.
ws.length = 0;
panel._renaming = named.entity_id;
await panel._rename(named, "   ");
assert.equal(ws[1].name, null);
assert.equal(ws[2].name_by_user, null);
assert.equal(panel._cellValue(named, "name", topo), "02:00:00:00:00:01"); // Empty restores the original.
ws.length = 0;
await panel._rename(named, "Not editing");
panel.hass.user.is_admin = false;
panel._renaming = named.entity_id;
await panel._rename(named, "Not an admin");
assert.equal(ws.length, 0);
panel.hass.user.is_admin = true;
let releaseRename;
panel.hass.callWS = message => { ws.push(message); return new Promise(resolve => { releaseRename = resolve; }); };
const renaming = panel._rename(named, "Once");
await panel._rename(named, "Twice");
assert.equal(ws.length, 1);
releaseRename({}); // Registry entry without a device: only the entity update follows.
await new Promise(resolve => setTimeout(resolve));
releaseRename({}); await renaming;
assert.equal(ws.length, 2);
// Completing one save must preserve an editor opened for another client.
for (const fail of [false, true]) {
  let finishFirst;
  panel.hass.callWS = async message => {
    if (message.type === "config/entity_registry/get") {
      return new Promise((resolve, reject) => {
        finishFirst = () => fail ? reject(Error("registry unavailable")) : resolve({});
      });
    }
    return {};
  };
  panel._renaming = named.entity_id;
  const savingFirst = panel._rename(named, fail ? "Failed save" : "First save");
  const second = device("Second client", "192.0.2.61", 50);
  await panel._startRename(second);
  assert.equal(panel._renaming, second.entity_id);
  finishFirst();
  await savingFirst;
  assert.equal(panel._renaming, second.entity_id);
  assert.equal(panel._renamePending.has(named.entity_id), false);
}
panel.hass.callWS = async () => { throw Error("private backend detail"); };
panel._renaming = named.entity_id;
await panel._rename(named, "Fails");
assert.equal(panel._renameError, "devices_rename_error");
assert.equal(panel._renamePending.size, 0);
assert.equal(panel._renaming, null);
// Complete names remain in the template, with the edit control first.
const completeName = "S21-Ultra-de-Juan-Manuel-con-un-nombre-completo";
const longNamed = device(completeName, "192.0.2.70", 50);
const flatten = value => {
  if (Array.isArray(value)) return value.map(flatten).join("");
  if (value?.strings) return value.strings.reduce((out, part, index) => out + part + flatten(value.values[index]), "");
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
};
panel.hass.user.is_admin = true;
const renderedName = flatten(panel._renderName(longNamed, topo));
assert.ok(renderedName.includes(completeName));
assert.ok(renderedName.indexOf("rename-button") < renderedName.indexOf("device-name"));
panel.hass.user.is_admin = false;
assert.ok(!flatten(panel._renderName(longNamed, topo)).includes("rename-button"));
assert.ok(flatten(panel._renderName(longNamed, topo)).includes(completeName));

// Both views use a localized date, while sorting still uses chronology.
panel.hass.language = "es";
panel.hass.config = { time_zone: "America/New_York" };
const wallTime = "2026-10-28T16:26:27";
const dateOptions = { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" };
const spanishWallTime = new Intl.DateTimeFormat("es", dateOptions).format(new Date(`${wallTime}Z`));
assert.equal(panel._formatLastActivity(wallTime), spanishWallTime); // Do not shift an offset-free HA wall time.
longNamed.attributes.last_activity = wallTime;
assert.equal(panel._cellValue(longNamed, "last", topo), spanishWallTime);
assert.ok(flatten(panel._renderCard(longNamed, topo, {})).includes(spanishWallTime));
assert.ok(!flatten(panel._renderCard(longNamed, topo, {})).includes(wallTime));
const utcTime = `${wallTime}Z`;
assert.equal(panel._formatLastActivity(utcTime), new Intl.DateTimeFormat("es", { ...dateOptions, timeZone: "America/New_York" }).format(new Date(utcTime)));
panel.hass.language = "en";
assert.equal(panel._formatLastActivity(wallTime), new Intl.DateTimeFormat("en", dateOptions).format(new Date(utcTime)));
for (const invalid of [null, undefined, "", "bad date", "2026-99-99T00:00:00"]) assert.equal(panel._formatLastActivity(invalid), "—");
panel.hass.config.time_zone = "not-a-time-zone";
assert.doesNotThrow(() => panel._formatLastActivity(utcTime));
const earlier = device("Earlier", "192.0.2.71", 50);
earlier.attributes.last_activity = "2026-10-31T23:59:59";
const later = device("Later", "192.0.2.72", 50);
later.attributes.last_activity = "2026-11-01T00:00:00";
panel._search = "";
panel._sort = "last";
panel._descending = false;
assert.deepEqual(Array.from(panel._visibleDevices([later, earlier], topo), d => d.entity_id), [earlier.entity_id, later.entity_id]);
console.log("PASS: numeric name/IP sorting, search, columns, preference restore, blocked storage, unavailable state, admin-only WAN writes, duplicate-write guard, failure feedback, admin-only registry renames and eight languages.");

// A service acknowledgement is not an authoritative state update.
const timers = new Map();
let nextTimer = 0;
context.setTimeout = fn => { timers.set(++nextTimer, fn); return nextTimer; };
context.clearTimeout = id => timers.delete(id);
const wan = new context.Panel();
const client = device("WAN test", "192.0.2.70", -40);
const otherClient = device("WAN control", "192.0.2.71", -40);
client.attributes.internet_blocked = false;
otherClient.attributes.internet_blocked = true;
wan.hass = { user: { is_admin: true }, states: { [client.entity_id]: client, [otherClient.entity_id]: otherClient } };
let wanCalls = [];
wan.hass.callService = async (...args) => { wanCalls.push(args); };
const cardBinding = (d, key) => {
  const card = wan._renderCard(d, topo, {});
  const i = card.strings.findIndex(s => s.includes(key));
  assert.ok(i >= 0, "missing card binding " + key);
  return card.values[i];
};
const changeWAN = async (d, desired) => {
  const control = { checked: desired };
  await cardBinding(d, "@change=")({ target: control });
  return control.checked;
};
const pushWAN = (d, blocked) => {
  d.attributes.internet_blocked = blocked;
  wan.hass = { ...wan.hass, states: { ...wan.hass.states, [d.entity_id]: d } };
  wan.willUpdate?.(new Map([["hass", null]]));
};
assert.equal(await changeWAN(client, true), true, "accepted block must not snap back to stale HA state");
assert.equal(cardBinding(client, ".checked="), true, "rerender keeps requested position while awaiting confirmation");
assert.equal(wan._wanPending.has(client.entity_id), true, "unconfirmed switch remains pending");
assert.ok(JSON.stringify(wan._renderCard(client, topo, {})).includes("devices_wan_pending"));
assert.equal(cardBinding(otherClient, ".checked="), true);
await changeWAN(client, false);
assert.equal(wanCalls.length, 1, "no repeat service while pending");
assert.equal(wanCalls[0][0], "miwifi");
assert.equal(wanCalls[0][1], "block_device");
assert.equal(wanCalls[0][2].entity_id, client.entity_id);
assert.equal(wanCalls[0][2].allow, false);
pushWAN(client, false);
assert.equal(cardBinding(client, ".checked="), true, "stale update does not clear pending");
pushWAN(client, true);
assert.equal(wan._wanPending.has(client.entity_id), false, "confirmed update releases guard");
assert.equal(cardBinding(client, ".checked="), true);
assert.equal(await changeWAN(client, false), false, "accepted unblock must not snap back");
assert.equal(wanCalls[1][2].allow, true);
assert.equal(cardBinding(client, ".checked="), false);
pushWAN(client, false);
assert.equal(wan._wanPending.has(client.entity_id), false);
pushWAN(client, true);
assert.equal(cardBinding(client, ".checked="), true, "external change wins after confirmation");
// A rejected service displays the actual value and releases guard.
wan.hass.callService = async () => { throw Error("failed"); };
assert.equal(await changeWAN(client, false), true);
assert.equal(wan._wanError, "devices_wan_error");
assert.equal(wan._wanPending.has(client.entity_id), false);
wan.hass.callService = async () => {};
assert.equal(await changeWAN(client, false), false);
assert.equal(timers.size, 1);
const [timer, expire] = [...timers.entries()][0]; timers.delete(timer); expire();
assert.equal(cardBinding(client, ".checked="), true, "timeout restores authoritative state");
assert.equal(wan._wanPending.has(client.entity_id), false);
assert.equal(wan._wanError, "devices_wan_unconfirmed");
assert.equal(timers.size, 0);
// Late confirmation after timeout updates the UI without any repeat write.
pushWAN(client, false);
assert.equal(cardBinding(client, ".checked="), false);
let finishEarly;
wan.hass.callService = () => new Promise(resolve => { finishEarly = resolve; });
const early = changeWAN(client, true);
pushWAN(client, true);
assert.equal(wan._wanPending.has(client.entity_id), true, "still guard while service is in flight");
finishEarly();
assert.equal(await early, true);
assert.equal(wan._wanPending.has(client.entity_id), false);
assert.equal(timers.size, 0, "confirmed before response needs no timer");
// Two distinct clients can be controlled independently; confirming one
// cannot unlock the other, even if they are represented in the same Mesh.
wan.hass.callService = async () => {};
assert.equal(await changeWAN(client, false), false);
assert.equal(await changeWAN(otherClient, false), false);
assert.equal(wan._wanPending.size, 2);
pushWAN(otherClient, false);
assert.ok(wan._wanPending.has(client.entity_id));
assert.ok(!wan._wanPending.has(otherClient.entity_id));
assert.equal(timers.size, 1);
wan.disconnectedCallback();
assert.equal(wan._wanPending.size, 0);
assert.equal(timers.size, 0);
console.log("PASS: delayed WAN confirmation, block/unblock, duplicate and external updates, rejection, timeout, early confirmation and per-client isolation.");

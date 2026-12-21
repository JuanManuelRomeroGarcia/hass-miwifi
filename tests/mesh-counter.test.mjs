import test from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";

// Run both page renderers and the badge component without a browser.
registerHooks({
  load(url, context, next) {
    if (!/\/(lit|localize|router|dialogs|miwifi-status-data|miwifi-router-specific|utils)\.js\?/.test(url))
      return next(url, context);
    return { shortCircuit: true, format: "module", source: `
      export class LitElement {}
      export const html = (strings,...values) => ({strings,values}), css = html;
      export const localize = x=>x, getRouterImage = ()=>"", navigate = ()=>{},
        showDialog = ()=>{}, formatSignal = String, logToBackend = ()=>{},
        getMainRouterMac = ()=>"aa";
    ` };
  }
});
globalThis.customElements = { define() {} };
const www = "../custom_components/miwifi/www/";
const {renderStatus} = await import(www+"pages/status.js");
const {renderTopologia} = await import(www+"pages/topologia.js");
const {MiwifiTopologia} = await import(www+"components/miwifi-topologia.js?v=__MIWIFI_VERSION__");

function badges(template) {
  if (Array.isArray(template)) return template.flatMap(badges);
  if (!template?.strings) return [];
  return template.values.flatMap((v,i) =>
    template.strings[i].endsWith('class="device-count-badge">') ? [String(v)] : badges(v));
}

for (const [name,id,state,expected] of [
  ["renamed", "sensor.actual", "11", "11"],
  ["zero", "sensor.actual", "0", "0"],
  ["missing", null, null, null],
  ["offline", "sensor.actual", "unavailable", null],
  ["unknown", "sensor.actual", "unknown", null],
  ["original", "sensor.miwifi_bb_devices", "5", "5"],
  ["foreign ID", "sensor.actual", "11", "11"],
]) test(name, async () => {
  const states = {}, registry = [];
  function add(entity_id, config_entry_id, key, state, graph) {
    states[entity_id] = {entity_id,state,attributes:{graph, ...(graph ? {dedicated_iot_wifi: graph.ip !== "3"} : {})}};
    registry.push({entity_id,config_entry_id,platform:"miwifi",unique_id:config_entry_id+key});
  }
  const leafs = [{ip:"2",mac:"bb"}, {ip:"3",mac:"cc"}];
  [{ip:"1",mac:"aa",is_main:true,leafs}, ...leafs].forEach(g =>
    add("sensor.miwifi_topology_"+g.mac,g.ip,"_topology_graph","ok",g));
  add("sensor.miwifi_aa_devices","1","-devices","9");
  add(name==="foreign ID"?"sensor.miwifi_bb_devices":"sensor.miwifi_cc_devices","3","-devices","7");
  add("sensor.main_lan","1","-devices_lan","2");
  add("sensor.node_lan_renamed","2","-devices_lan","0");
  add("sensor.node_24_renamed","2","-devices_2_4","16");
  add("sensor.node_5_renamed","2","-devices_5_0","3");
  const iot = name === "unknown" ? "unavailable" : "0";
  add("sensor.node_iot_renamed","2","-devices_iot",iot);
  add("sensor.node_guest_renamed","2","-devices_guest","0");
  // A sensor with the old guessed ID can belong to another router.
  add("sensor.miwifi_bb_devices_5g","3","-devices_5_0","99");
  add("sensor.other_lan","3","-devices_lan","unknown");
  add("sensor.other_gaming","3","-devices_5_0_game","unavailable");
  add("sensor.other_iot","3","-devices_iot","0");
  if (name === "zero") add("sensor.node_gaming","2","-devices_5_0_game","0");
  else {
    add("sensor.node_gaming","2","-devices_5_0_game","0");
    // A stale/disabled registry row is not a device state.
    delete states["sensor.node_gaming"];
  }
  add("sensor.other_guest","3","-devices_guest","7");
  add("sensor.other_guest_duplicate","3","-devices_guest","8");
  if (id) add(id,"2","-devices",state);
  let registryCalls = 0;
  const hass = {states,entities:{},callWS:async ({type})=>{
    registryCalls++;
    assert.equal(type,"config/entity_registry/list");
    return registry;
  }};
  const status = await renderStatus(hass);
  const page = await renderTopologia(hass);
  const component = new MiwifiTopologia();
  page.values.forEach((v,i)=> component[page.strings[i].match(/\.(\w+)=$/)[1]]=v);
  assert.deepEqual({
    totals: status.values[0].slice(4).map(s=>s.items[0].value),
    badges: badges(component.render())
  }, {totals:[expected??"unavailable","7"], badges:["9",expected??"—","7"]});
  const section = index => status.values[0][index].items.map(item => item.value);
  const unavailable = "unavailable";
  assert.deepEqual(section(4), [expected??unavailable,"0","16","3",...(name==="zero"?["0"]:[]),iot,"0"]);
  assert.deepEqual(section(2), ["9","2",unavailable,unavailable,unavailable]);
  assert.deepEqual(section(5), ["7",unavailable,unavailable,"99",unavailable,unavailable]);
  const labels = index => status.values[0][index].items.map(item => item.label);
  assert.equal(labels(4).includes("label_devices_5g_game"), name==="zero");
  assert.ok(labels(4).includes("label_devices_iot"));
  assert.ok(labels(5).includes("label_devices_5g_game"));
  assert.ok(!labels(5).includes("label_devices_iot"));
  states["sensor.node_24_renamed"].state = "15";
  assert.equal((await renderStatus(hass)).values[0][4].items[2].value,"15");
  assert.equal(registryCalls,1);
});

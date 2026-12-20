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
    states[entity_id] = {entity_id,state,attributes:{graph}};
    registry.push({entity_id,config_entry_id,platform:"miwifi",unique_id:config_entry_id+key});
  }
  const leafs = [{ip:"2",mac:"bb"}, {ip:"3",mac:"cc"}];
  [{ip:"1",mac:"aa",is_main:true,leafs}, ...leafs].forEach(g =>
    add("sensor.miwifi_topology_"+g.mac,g.ip,"_topology_graph","ok",g));
  add("sensor.miwifi_aa_devices","1","-devices","9");
  add(name==="foreign ID"?"sensor.miwifi_bb_devices":"sensor.miwifi_cc_devices","3","-devices","7");
  add("sensor.band","2","-devices_lan","8");
  if (id) add(id,"2","-devices",state);
  const hass = {states,entities:{},callWS:async ({type})=>{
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
});

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
const source = fs.readFileSync("custom_components/miwifi/www/components/miwifi-iot.js", "utf8").replace(/^import .*;\r?\n/gm, "");
const context = vm.createContext({LitElement: class {}, html: (strings, ...values) => ({strings, values}),
  localize: key => key, customElements: {define() {}}});
vm.runInContext(source + "\nglobalThis.Panel = MiWiFiIot;", context);
const panel = new context.Panel();
let calls = 0;
panel.routerMac = "02:00:00:00:00:01";
panel.hass = {user: {is_admin: false}, callWS: async message => {
  calls++; assert.equal(message.type, "miwifi/iot_read");
  return {enabled: true, writable: false, bands: [{ssid: "IoT", encryption: "psk2"}, {ssid: "IoT5", encryption: "psk2"}]};
}};
await panel._load(); assert.equal(calls, 0);
panel.hass.user.is_admin = true;
await panel._load(); assert.equal(calls, 1);
assert.equal(panel.snapshot.enabled, true);
assert.equal(panel.snapshot.bands.length, 2);
assert.ok(!source.includes("miwifi/iot_write"));
assert.ok(!source.includes("password"));
console.log("PASS: IoT read only, admin gate, no password or write path.");

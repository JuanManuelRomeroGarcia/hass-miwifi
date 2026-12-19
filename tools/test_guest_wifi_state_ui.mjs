// Test the actual guest form read path, without changing its write path.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../custom_components/miwifi/www/components/miwifi-settings.js", import.meta.url), "utf8")
  .replace(/^import .*;\r?\n/gm, "").replace("export class", "class");
const context = vm.createContext({
  LitElement: class { requestUpdate() {} },
  html: () => "", localize: key => key, customElements: {define() {}},
});
vm.runInContext(source + "\nglobalThis.Panel = MiWiFiSettingsPanel;", context);
const cases = [
  [{enabled: "1", status: "0"}, false],
  ...["1", 1, true, "true", "on", "yes"].map(status => [{enabled: "0", status}, true]),
  ...["0", 0, false, "false", "off", "", "unknown"].map(status => [{enabled: "1", status}, false]),
  ...["1", 1, true].map(enabled => [{enabled}, true]),
  ...["0", 0, false].map(enabled => [{enabled}, false]),
  [{enabled: "1", status: null}, true],
  [{}, false],
];
for (const [guest, expected] of cases) {
  const panel = new context.Panel();
  panel.hass = {
    user: {is_admin: true}, states: {},
    callWS: async () => ({wifis: {guest}}),
    callService: () => assert.fail("Read must not write"),
  };
  await panel._fetchWifis();
  assert.equal(panel.guestError, null);
  assert.equal(panel.guestOrig.enabled, expected, JSON.stringify(guest));
  assert.equal(panel.guestForm.enable, expected, JSON.stringify(guest));
  assert.equal(panel._guestIsDirty(), false);
}
console.log("Guest Wi-Fi operational state: " + cases.length + " cases passed.");

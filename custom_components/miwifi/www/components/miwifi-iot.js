import { LitElement, html } from "../vendor/lit.js?v=__MIWIFI_VERSION__";
import { localize } from "../translations/localize.js?v=__MIWIFI_VERSION__";

import { formatWifiEncryption } from "../pages/utils.js?v=__MIWIFI_VERSION__";

class MiWiFiIot extends LitElement {
  static properties = {hass: {}, routerMac: {}, snapshot: {state: true}, busy: {state: true}, error: {state: true}};
  constructor() { super(); this.snapshot = null; this.busy = false; this.error = ""; this._attempted = false; this._epoch = 0; this._snapshotMac = null; }
  createRenderRoot() { return this; }
  updated(changed = new Map()) {
    if (changed.has("routerMac") && changed.get("routerMac") !== undefined) {
      this._epoch++; this.snapshot = null; this.error = ""; this._attempted = false; this._snapshotMac = null;
    }
    if (!this._attempted && !this.busy && this.hass?.user?.is_admin && this.routerMac) { this._attempted = true; this._load(); }
  }
  async _load() {
    if (this.busy || !this.hass?.user?.is_admin || !this.routerMac) return;
    this.busy = true; this.error = ""; this.snapshot = null;
    const epoch = ++this._epoch, owner = this.routerMac;
    try {
      const data = await this.hass.callWS({type: "miwifi/iot_read", router_mac: owner});
      if (epoch !== this._epoch || owner !== this.routerMac) return;
      if (typeof data?.enabled !== "boolean" || !Array.isArray(data.bands) || data.bands.length !== 2) throw Error();
      this.snapshot = data; this._snapshotMac = owner;
    } catch { if (epoch === this._epoch) this.error = localize("iot_error"); }
    finally { this.busy = false; }
  }
  render() {
    if (!this.hass?.user?.is_admin) return html``;
    return html`<div class="section">
      <h3>${localize("iot_title")}</h3><p class="note">${localize("iot_hint")}</p>
      ${this.error ? html`<p role="alert">${this.error}</p>` : ""}
      ${this.snapshot && this._snapshotMac === this.routerMac ? html`
        <p>${localize("guest_enable")}: ${localize(this.snapshot.enabled ? "router_specific_on" : "router_specific_off")}</p>
        ${this.snapshot.bands.map((band, index) => html`<div class="wifi-block">
          <h4>${localize(index === 0 ? "wifi_title_24g" : "wifi_title_5g")}</h4>
          <div class="row"><mw-input><label>${localize("guest_ssid")}</label><input readonly .value=${band.ssid} /></mw-input>
          <mw-input><label>${localize("guest_encryption")}</label><input readonly .value=${formatWifiEncryption(band.encryption)} /></mw-input></div>
        </div>`)}
      ` : ""}
      <div class="right"><button class="miwifi-button" ?disabled=${this.busy} @click=${() => this._load()}>${localize(this.busy ? "ui_loading" : "ui_reload")}</button></div>
    </div>`;
  }
}
customElements.define("miwifi-iot", MiWiFiIot);

# Experimental router API laboratory

This branch is a continuing laboratory, not a stable release. Its stable base
is stable `main` at `4164d709` (MiWiFi 3.13.10 plus the AP mode wording change); model support and firmware behaviour must be confirmed
independently. It does not include other pending pull requests by default.

## Evidence already collected

- Read-only community inventory and captures have been exercised on an RC01
  (BE10000, firmware 1.1.56) and an RC06 (BE7000, firmware 1.1.38).
  The thermal-control endpoint responded on the RC01 and the steering endpoint
  on the RC06. A response does not establish every field's meaning or units.
- The maintainer has checked the model-specific panel on an installation. The
  RC01 temperature represents the maximum of seven inputs; firmware fan RPM
  can be estimated, so zero does not prove that the fan has stopped.
- API discovery and capture remain separate from normal Home Assistant polling.
  Discovery does not authorize automatic calls to new routes. See the
  [community guide](https://github.com/JuanManuelRomeroGarcia/hass-miwifi/wiki/Router-API-community)
  and review all exported reports for private information before sharing.

## Experimental and not yet verified

This synchronization keeps the integration, model-specific panels, and IoT
read path exactly as in `main`. Do not assume compatibility outside verified
models, roles or firmware. There is no IoT configuration write endpoint in
this checkout. The old simulated write experiment remains available in branch
history at `68c5c89`; it is not carried into the runtime.

The standard Wi-Fi controls retain their existing behaviour. Community probes
remain read-only and bounded; use the tools and firmware authentication only on
a trusted network, and never publish passwords, raw captures or private router
data. A successful probe does not establish that a write is safe.

## Manual AP ownership capture (#396)

[`tools/mesh_ownership_capture.py`](tools/mesh_ownership_capture.py) compares client
lists from a primary router and two independent APs (`main`, `r3`, `r4`, the
historical prompt labels) before, during and after a client roams. It is an
interactive diagnostic for a computer on the trusted LAN, **not** a Home
Assistant integration, a background job or an HA diagnostic export. Do not copy
it into `custom_components` or run it against equipment you do not own or manage.

1. From the checkout root, use a Python 3.11+ virtual environment and install
   `httpx` in that environment. No Home Assistant installation is required.
2. Run `python tools/mesh_ownership_capture.py` in an interactive terminal.
   Enter a new `.json` path, the three private IPv4 addresses and the login
   algorithm already used by each router. Credentials are input without echo.
   Router and target client MACs are optional; leave an input blank to omit it.
3. Press Enter at each prompt to sample before, during and after the normal roam.
   The script opens one login session per router, queries only three fixed client
   list routes and does not change settings or force a roam. It uses local HTTP,
   so use a trusted network; no proxies or redirects are used.
4. Review the report before sharing. MAC and interface aliases are consistent
   only inside one run. Timestamps, counts and topology context can still be
   sensitive. Do not share credentials, raw responses or unreviewed output.

Recovered from `7150efc` and adapted only for the current laboratory. The
anonymization and transport limits are checked offline using synthetic inputs;
this synchronization was not tested on physical routers.

CI exercises Home Assistant 2026.11.0 and 2026.12.0, each with maintained and
legacy regression suites. See [tests/README.md](tests/README.md) for setup and
the test commands. This matrix does not change the integration's minimum Home
Assistant version or prove physical compatibility with untested routers.

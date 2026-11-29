# Experimental router API laboratory

This branch is a continuing laboratory, not a stable release. Its stable base
is MiWiFi 3.13.6; model support and firmware behaviour must be confirmed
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

The model-specific diagnostics, unified Wi-Fi controls and IoT panel remain
experimental and must not be assumed to apply to other models, roles or
firmware. **IoT configuration writes are disabled**, including on RC01 1.1.56:
only simulated saves have been tested. Read access remains scoped to the
supported main RC01, and the write code remains guarded for future validation.
Never enable that guard on another person's router without explicit permission
and a reviewed recovery procedure.

The standard Wi-Fi controls retain their existing behaviour. Community probes
remain read-only and bounded; use the tools and firmware authentication only on
a trusted network, and never publish passwords, raw captures or private router
data. A successful probe does not establish that a write is safe.

CI exercises Home Assistant 2026.10.0 and 2026.11.0, each with maintained and
legacy regression suites. See [tests/README.md](tests/README.md) for setup and
the test commands. This matrix does not change the integration's minimum Home
Assistant version or prove physical compatibility with untested routers.

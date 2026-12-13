# Verified router profiles — candidate for physical retest

This extracts the reviewed RC01 / RC06 on-demand panels from #373 onto the current stable base. It does not merge the laboratory branch, change normal polling, or enable any new router write API.

| Model | Firmware | Verified role | Optional features |
| --- | --- | --- | --- |
| BE10000 (RC01) | 1.1.56 | Main | Router diagnostics, unified Wi-Fi, read-only IoT |
| BE7000 (RC06) | 1.1.38 | Mesh leaf | Router diagnostics, unified Wi-Fi |

The initial evidence is from the maintainer's routers. The original #373 has prior physical read evidence and synthetic tests; the extracted candidate needs a new HA Test run. Port labels describe capabilities, not negotiated speeds; the Mesh backhaul value is a preference. RC01 thermal control reports the maximum of seven inputs, fan RPM may be estimated. Missing data stays missing.

Extend the explicit catalogue in `custom_components/miwifi/router_capabilities.py` only after reviewing a redacted capture for the exact model, firmware, role and API semantics. The frontend consumes capabilities rather than guessing from SSIDs or exposing arbitrary routes. Unverified profiles retain ordinary integration behaviour. No new periodic requests are made. IoT is strictly read-only, with no passwords in the panel or retained endpoint diagnostics and no write WebSocket command.

HA Test: compare the original stable baseline on the same routers, check main and Mesh panel identity, read/refresh both diagnostic blocks, verify unified versus split networks without duplicating SSID/password forms, check IoT state against the Xiaomi app, and verify unsupported profiles make no additional requests. Check logs, registry and native roaming. No changes to real router configuration or production HA are required for these reads. Any physical switch/write test requires separate authorization and recovery planning.

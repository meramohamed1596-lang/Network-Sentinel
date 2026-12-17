# FINAL KNOWN LIMITATIONS — Network Sentinel

These are honest limitations. The project is submission-ready within them.

## 1. Automation does not perform real remediation
- **No remediation executor is implemented.** The engine can select a mode, propose actions, and enforce approval/rejection gates, but it cannot change any device, network, or configuration.
- Approving an unimplemented action records status `failed` with `error` = "No remediation executor is implemented for action type '…'; no changes were made." It is never reported as `executed`.
- `executed` appears only if a future registered executor performs a verified change and returns success.
- Full mode auto-executes nothing by default (empty allow-list). High-risk/destructive/security/connectivity actions always require explicit approval.

## 2. Simulation is an internal deterministic model
- The simulator runs on the stored network model (connectivity, IPs, VLANs, static routes, ACLs). It is not a packet-accurate emulator and does not connect to external labs.
- Limitations are reported in the result (`unsupported_features`, `findings`) rather than hidden.
- An Up link whose interfaces are absent from the configs is treated as unverified and simulated as passing (declared Up), with an info finding.

## 3. Browser verification
- The application was verified with real Playwright/Chromium browser automation
  (39/39 checks, 0 console errors) against an isolated temporary database, in
  addition to the backend/HTTP tests. Rendering was exercised in a real browser;
  only screenshot-level visual regression is not automated.

## 4. Legacy NetBox/EVE columns
- `schema.sql`/migrations retain unused legacy columns (`netbox_url`, `netbox_token`, `netbox_id`, `eve_node_id`). They are not required and no integration uses them. Negative tests assert the app has no EVE-NG/GNS3/NetBox dependency.

## 5. Development server
- `python app.py` runs Flask's development server on 127.0.0.1:5000. For production use a WSGI server and set `SECRET_KEY`.

## 6. Proposal generation may duplicate
- `analyze_and_propose_actions` can create duplicate proposals if invoked repeatedly. It is not auto-invoked at startup; nothing runs automatically.

## 7. Test isolation (fixed)
- All tests use a temporary database. The Streamlit import subprocess and every
  route/data test override the database path, so the project database
  (`network_system.db`) is never opened or rewritten by the suite. Verified: the
  full suite run with no environment override leaves the database SHA-256 and
  row counts unchanged.

## Not limitations (explicitly verified)
- Default automation mode is `disabled`; no automation starts on application startup.
- Approval/rejection/execution gates are enforced server-side.
- Snapshots and rollback restore saved configurations without touching unrelated user data.
- EVE-NG/GNS3/NetBox are not required.
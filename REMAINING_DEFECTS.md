# REMAINING DEFECTS — Network Sentinel

The three user-reported problems (modes, Fix Review, copy/paste) were reproduced in a real browser, fixed, and re-verified. The items below are the remaining, honest limitations. **The project is not claimed to perform real remediation.**

## 1. Automation performs no real remediation (by design, documented)
- `_AUTOMATION_EXECUTORS` is empty. No device/network/config is ever changed.
- Approving an unimplemented action records status **failed** with error "No remediation executor is implemented…". It is never reported as executed.
- Full mode auto-executes nothing (empty allow-list); high-risk/destructive/security/connectivity actions always remain pending.
- **Impact:** Automation is a proposal + approval-gate system, not an executor. This is stated in the UI and docs.

## 2. Fix Review only has one safe auto-correction
- The only implemented verified-safe fix is Cisco `interface range` spacing (`...0/1-24` → `...0/1 - 24`).
- All other issues (missing subnet mask, weak/again credentials, Telnet, permissive ACLs, unsupported commands) intentionally have **no** auto-fix because inventing values is forbidden. The UI now explains this and lists counts instead of a bare "no fixes" message.
- **Impact:** For most real configs, Fix Review shows an explanation, not corrections. This is correct behavior, not a missing feature.

## 3. Simulation is a deterministic internal model
- Not packet-accurate; does not emulate a real device OS. Limitations are reported in the result (`findings`, `unsupported_features`).

## 4. Test-suite side effect on the delivery DB file (content preserved)
- `streamlit_app.py` calls `init_db()` at import. Running `python -m unittest discover -s tests` from the delivery folder imports it, which runs idempotent schema init against the delivery DB. This updates SQLite's internal change counter (file hash changes) but **does not change any user data** (verified: integrity ok, same 2 users, 1 device, 0 test rows).
- **Recommendation:** run tests with `NETWORK_SENTINEL_DATABASE` set to a temp copy to avoid touching the delivery DB file:
  `$env:NETWORK_SENTINEL_DATABASE = "$env:TEMP\ns_test.db"; python -m unittest discover -s tests`

## 5. No GUI visual/pixel verification
- Browser automation used headless Chromium (DOM/interaction level). Visual styling was not pixel-reviewed.

## 6. Development server
- `python app.py` uses Flask's dev server. For production, use a WSGI server and set `SECRET_KEY`.

## Explicitly NOT defects (verified working)
- Modes persist across reload and restart and now change observable behavior via Run Analysis.
- Copy/paste works in the configuration editor; Copy button has a fallback.
- Approval/rejection are server-side gated; executed is honest.
- Snapshots/rollback restore saved configurations.
- EVE-NG/GNS3/NetBox are not required.
- Existing users/data/backups preserved (delivery DB content intact).

## Readiness
Major functions work and the reported defects are fixed. The project is ready for demonstration **with the clear, documented limitation that Automation performs no actual remediation** (proposals/gates only) and the simulation is a deterministic model.
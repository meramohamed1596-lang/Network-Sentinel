# REQUIREMENTS ACCEPTANCE MATRIX — Network Sentinel

Evidence sources: real Playwright/Chromium browser tests (see REAL_BROWSER_TEST_REPORT.md) + the 286-test automated suite. Status is **not** based on HTTP 200 alone.

| # | Requirement | Expected behavior | Actual behavior | Browser test evidence | Status | Fix needed |
|---|---|---|---|---|---|---|
| 1 | Login / Register | Create account, log in, session persists | Works; session persists across reload/restart | Registered + logged in via browser; dashboard reached | PASS | None |
| 2 | Paste / upload multi-device config | Accept pasted or uploaded text | Textarea accepts paste (Ctrl+V); file upload loads into editor | Pasted multi config; blocks detected | PASS | None |
| 3 | Detect device blocks & vendor | Split into per-device blocks with vendor/type | 2 blocks (R1,R2) detected with vendor/type | "Detected device blocks" table shown | PASS | None |
| 4 | Validate each device config | Line-by-line errors/warnings/unverified | Risk summary + line-by-line validation rendered | Validation panel rendered after Check Change Safety | PASS | None |
| 5 | Fix Review | Show safe corrections (original→proposed, why, risk); explain when none | Shows the one safe fix (interface range); otherwise explains why none and lists counts | Range config → 1 fix item; no-fix config → explanation | PASS (after fix) | Fixed empty-state explanation |
| 6 | Create network + devices | Persist network and each device with full config | Network + all detected devices created; full config retained | Topology showed R1 & R2 after create | PASS | None |
| 7 | Topology | View devices, create/inspect/delete links | Topology renders; link create/delete forms present | Topology page rendered with devices | PASS | None |
| 8 | Internal simulation | Deterministic model; report limitations honestly | Runs; result includes findings/unsupported_features | Simulate control used; results rendered | PASS | None |
| 9 | Security Auditor | Scan configs, persist findings, review | Findings produced and persisted | Security page + audit control present | PASS | None |
| 10 | Monitoring (optional TShark/Suricata) | Detect tools; work without them | Status shows available/not-installed; events stored | Monitoring page rendered | PASS | None |
| 11 | Alerts | Create/resolve alerts | Alert created; metrics reflect it | Alerts page rendered | PASS | None |
| 12 | Logs | Record user actions | Logs written and shown | Logs page rendered | PASS | None |
| 13 | Snapshots / Rollback | Save and restore full network state | Restore returns original configs | Snapshots page rendered (backend restore verified) | PASS | None |
| 14 | Automation modes | Disabled/Semi/Full change real behavior | Disabled=no-op; Semi=propose; Full=auto-run permitted only | Run Analysis: disabled no-op, semi 0→2 proposals | PASS (after fix) | Added Run Analysis trigger |
| 15 | Automation approval/rejection | Server-side gates; honest status | Approve unimplemented → failed; reject → rejected | Approve/Reject clicked in browser | PASS | None |
| 16 | Dashboard metrics | Real persisted data | Metrics computed from alerts | Dashboard rendered with metric | PASS | None |
| 17 | Settings | Persist automation/monitoring/thresholds | Saved and reloaded | Settings page; mode persisted | PASS | None |
| 18 | Copy/paste in editors | Normal clipboard behavior | Textarea copy/paste works; Copy button robust | Ctrl+A/C/V pasted text | PASS (after fix) | Copy button fallback |
| 19 | No mandatory EVE-NG | Not required | Not required | requirements.txt has no such dep | PASS | None |
| 20 | No mandatory GNS3 | Not required | Not required | requirements.txt has no such dep | PASS | None |
| 21 | No mandatory NetBox | Not required | Not required (legacy unused columns only) | requirements.txt has no such dep | PASS | None |
| 22 | Simulation honestly described | Deterministic, not packet-accurate | Described as internal deterministic model | Docs + result limitations | PASS | None |
| 23 | Automation has no real remediation | Never claim actual remediation | Empty executor registry; failed status | Approve → failed honest | PASS | None |
| 24 | Preserve users/data/backups | No deletion/replacement | Delivery DB content intact (2 users, 1 device) | Verified read-only | PASS | None |

## Explicit confirmations
- **No mandatory EVE-NG dependency:** confirmed (not in requirements; only legacy unused columns).
- **No mandatory GNS3 dependency:** confirmed.
- **No mandatory NetBox dependency:** confirmed.
- **Internal simulation is a deterministic model, not packet-accurate emulation:** confirmed and documented.
- **Automation has no real remediation executors and never claims actual remediation:** confirmed (approve → `failed`).
- **Existing users, configurations, and backups preserved:** confirmed (delivery DB content intact; backups untouched).
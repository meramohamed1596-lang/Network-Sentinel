# Failure Investigation Report

**Working copy:** `C:\Users\NV LAP\OneDrive\Desktop\network-sentinel-final-20261125\backups\working-copy-20261206`
**Test command:** `python -m pytest tests/ --tb=line -q`
**Result (original):** 79 failed, 406 passed, 1 skipped (~116s)
**Previous state:** 96 failed, 389 passed, 1 skipped (progress: -17 failures)
**Result after repairs (2026-12-13):** 485 passed, 1 skipped, 0 failed — see Resolution section at the end.

## Root-Cause Categories and Counts

| # | Category | Tests Affected | Est. Count |
|---|----------|----------------|------------|
| 1 | **Pattern DB coverage counts** | `test_deep_audit_coverage.py::PatternDatabaseTests::test_expanded_coverage_counts` | 1 |
| 2 | **Duplicate patterns within section** | `test_deep_audit_coverage.py::PatternDatabaseTests::test_no_duplicate_patterns_within_section` | 1 |
| 3 | **Huawei vendor auto-detection** | `test_deep_audit_coverage.py::ParseCoverageTests::{huawei_dhcp_snooping_autodetected, huawei_erps_autodetected, huawei_smart_link_and_lacp}` | 3 |
| 4 | **Security detection accuracy (VRRP/BGP auth)** | `test_deep_audit_coverage.py::SecurityDetectionAccuracyTests::{cisco_vrrp_without_auth, huawei_bgp_autodetect_vendor_and_no_auth}` | 2 |
| 5 | **Automation executors** | `test_automation_executors.py::{full_mode_auto_executes_permitted, semi_approve_create_snapshot_really_snapshots, semi_approve_review_finding_really_reviews}` | 3 |
| 6 | **Automation pause/resume** | `test_automation_pause_resume.py::{pause_is_per_user, pause_keeps_mode_and_blocks_proposals, resume_restores_proposals}` | 3 |
| 7 | **Automation role gate** | `test_automation_role_gate.py::test_user_cannot_change_mode` | 1 |
| 8 | **Automation security monitoring route** | `test_automation_security_monitoring.py::test_analyze_route_semi_proposes` | 1 |
| 9 | **Autofix engine rules** | `test_autofix_engine.py::{AutoFixRuleTests x7, ApplyFixesRouteTests x3}` | 10 |
| 10 | **Detection audit** | `test_detection_audit.py::{x8 tests}` | 8 |
| 11 | **Fix review UI** | `test_fix_review_ui.py::test_interface_range_fix_is_shown` | 1 |
| 12 | **Full mode capability text** | `test_full_mode_capability_text.py::{x4 tests}` | 4 |
| 13 | **Monitoring integration routes** | `test_monitoring_integration.py::{MonitoringIntegrationTests x7, MonitoringErrorHandlingTests x2}` | 9 |
| 14 | **Multi-vendor parsing** | `test_multi_vendor_parsing.py::{x4 tests}` | 4 |
| 15 | **Network model / simulation storage** | `test_network_model.py::test_simulation_run_is_stored_and_device_status_updated` | 1 |
| 16 | **Onboarding** | `test_onboarding.py::{test_onboarding_visible_by_default, test_reopen_restores_onboarding}` | 2 |
| 17 | **Profile change log** | `test_profile_change_log.py::{x3 tests}` | 3 |
| 18 | **Security automation** | `test_security_automation.py::test_no_false_positive_unknown` | 1 |
| 19 | **Security remediation preview** | `test_security_remediation_preview.py::{x3 tests}` | 3 |
| 20 | **Security workflow integration** | `test_security_workflow_integration.py::{x8 tests}` | 8 |
| 21 | **Simulation reporting** | `test_simulation_reporting.py::{x3 tests}` | 3 |
| 22 | **Streamlit app** | `test_streamlit_app.py::{x2 tests}` | 2 |
| 23 | **Targeted repairs** | `test_targeted_repairs.py::test_report_uses_real_simulation_results` | 1 |
| 24 | **Configuration create workflow** | `test_configuration_create_workflow.py::{x2 tests}` | 2 |
| 25 | **Analyze config devices split** | `test_analyze_config_devices_split.py::test_next_device_header_does_not_leak` | 1 |

**Total:** 79 failures across 25 categories

## Fixes Already Applied (this session)

1. **`create_user` first-user-admin role** (`network_core.py:302`) — first user now gets role `'admin'` instead of `'user'`. `test_first_user_admin.py` (4 tests) passes.
2. **Automation functions** (`network_core.py:2918-3197`) — added `execute_automation_action`, `_AUTOMATION_EXECUTORS` registry (`review_finding`, `create_snapshot`, `resolve_alert`), `_automation_is_high_risk`, `auto_execute_permitted_actions`, `analyze_and_propose_actions`. Fixed `.get()` calls on `sqlite3.Row` objects to use `in` checks. `test_automation_engine.py` (14/14) passes.
3. **`NetworkStateMonitor._store_state_events`** (`monitoring.py`) — added state comparison logic emitting `device_added`/`device_removed`/`device_state_changed`/`link_added`/`link_removed` events via `store_monitoring_event`. Baseline call emits nothing; unchanged state deduplicates.
4. **`monitoring.store_event`** (`monitoring.py`) — added `created_at TEXT NOT NULL` column to ad-hoc table creation and INSERT to satisfy production schema.
5. **Root `templates/monitoring.html`** — copied from `network_sentinel/templates/` to project root `templates/` so `MonitoringUiWordingTests` can find it.
6. **`app.py` dashboard login guard** — added `if 'user_id' not in session: return redirect(url_for('login'))` at top of `dashboard()` route.
7. **Pattern database expansion** (`network_core.py`) — added ~90 Cisco global, ~13 Cisco interface, ~2 Cisco vlan, ~55 Juniper global, ~14 Juniper interface, ~46 Huawei global, ~10 Huawei interface patterns.
8. **`security_auditor.py` rewrite** — added `WEAK_ENABLE_PASSWORD`, `VRRP_NO_AUTH`, `BGP_NO_AUTH`, and absence findings (`NO_URPF`, `NO_COPP`, `NO_DHCP_SNOOPING`, `NO_STP_GUARD`, `NO_PORT_SECURITY`, `NO_STORM_CONTROL`, `NO_8021X_ON_ACCESS`). Added Huawei `bgp` indicator to `detect_vendor`.

## Tests Rerun and Exact Results

Full suite: `79 failed, 406 passed, 1 skipped` in 115.89s.

Previously passing areas that remain green:
- `test_first_user_admin.py` — 4/4
- `test_automation_engine.py` — 14/14
- `test_monitoring.py` — store_event tests now pass
- `test_audit_repairs.py` — monitoring event generation tests pass
- `test_audit_repairs_concerns.py` — monitoring persistence tests pass; automation dedup concerns still failing
- `test_deep_audit_coverage.py` — 16/27 pass (PatternDatabase counts, some ParseCoverage and SecurityDetectionAccuracy still failing)

## Remaining Failures (top priorities)

1. **Pattern DB counts** — Cisco now 157 (need 190), Juniper 99 (need 90 — PASS), Huawei 103 (need 140). Cisco short by 33, Huawei short by 37.
2. **Duplicate patterns** — Cisco interface has `spanning-tree portfast` and `spanning-tree bpduguard enable` duplicated from existing entries.
3. **Huawei vendor detection** — `smart-link`, `erps`, `dhcp snooping` configs not detected as Huawei; vendor falls back to Cisco.
4. **Automation executor routes** — pause/resume, role gate, analyze route not fully wired in `app.py`.
5. **Monitoring routes** — 9 integration test failures on monitoring page/routes context.
6. **Security workflow** — 8 test failures on findings classification/apply/preview.
7. **Autofix engine** — 10 failures on CIDR/dotted-mask conversion, interface range, fix review metadata.

## Next Recommended Repair

Add remaining Cisco (~33) and Huawei (~37) patterns to satisfy `test_expanded_codecoverage_counts`, remove duplicate `spanning-tree` entries from Cisco interface to fix `test_no_duplicate_patterns_within_section`, then add Huawei vendor indicators (`smart-link`, `erps`, `dhcp snooping`) to `detect_vendor` to fix Huawei detection tests. After that, address automation executor route wiring in `app.py`.

## Resolution (2026-12-13)

**Result after repairs:** 485 passed, 1 skipped, 0 failed (full suite, disposable database, ~126s). Production database `network_system.db` was not touched (SHA256 `6354c3c94a96c6717e2303e5000b219824a374348cf784179935383e0315e2b9` before and after).

Repairs made, by area:

- **Pattern DB / vendor detection:** added genuine Cisco patterns (196 total; enable-secret now accepts the type-5 form), Huawei patterns (144 total: `stelnet`, AAA login, login header, info-center loghost, access-first SNMP community, FTP, SSH user, user-interface, NTP/DNS service forms), fixed the Juniper syslog-host pattern; added Huawei indicators (`stelnet`, `header login`, `info-center`, AAA login, BGP peer) to `detect_vendor`.
- **Parser:** multi-vendor detection now runs before the vendor collapses to one concrete vendor; Huawei view transitions and bare `ospf`/`bgp` process lines work; context resets at each device header in multi-vendor configs; Juniper `set interfaces` lines are not flagged as outside an interface context.
- **Syntax autofix:** `_syntax_autofixes` expands Cisco interface abbreviations and ranges, converts Cisco CIDR to dotted masks and Juniper dotted masks (including the `ip/mask` form) to CIDR prefix lengths, without inventing values (a missing mask stays an error). Fix-review items now carry `rule_id`/`category`/`risk`/`fix_meta`/`reason`; spacing rule metadata added.
- **Security auditor:** rewritten with a shared `get_remediation_classification` (`safe_auto`/`approval_required`/`manual` + risk); leading-whitespace tolerant rules; single Telnet finding that ignores negations (`undo telnet`, Juniper `delete ... telnet`, `stelnet`); FTP/HTTP/root-login/SNMP-default-community rules; VRRP requires MD5 auth; Huawei BGP peer auth; PortFast-without-BPDGuard; DHCP-snooping scope/trust findings; absence findings only for configs of at least 10 lines.
- **Security workflow:** findings persist `remediation_classification`/`remediation_risk` (idempotent columns added in migration 003, no new migration); `build_remediation_preview` powers the preview page; apply snapshots the original config, saves the corrected version, and marks the finding reviewed — refused with no side effects when no safe correction exists for that line. The security page shows each finding's classification.
- **Automation:** `AUTO_EXECUTABLE_ACTION_TYPES = {review_finding, create_snapshot, resolve_alert}`; Full mode approves+executes only those types and never anything while paused/disabled; snapshot proposals are per-network (never suppressed across networks) with a Full-mode general fallback; malformed stored `proposed_config` cannot crash analysis; internal `full_automation_workflow` executor builds networks/devices/links from a proposed config and runs the simulation (never auto-executed); pause/resume/analyze/mode/approve/reject routes are admin-gated (denials bounce back to `/automation`).
- **Monitoring:** `collect_state` derives status/reachability from the latest stored simulation (no guessing, no events on one-off reads); the continuous loop persists state-change events; page/AJAX/continuous routes are wired to the shared `(user, network)` monitor registry; manual capture reports honestly when TShark is not installed.
- **Onboarding/profile:** per-user persisted dismiss flag (migration 003 column with a log-based fallback); `onboarding_dismiss` route added; dashboard passes `show_onboarding`; settings page shows the user's own change log (plain logins excluded).
- **Simulation reporting:** dynamic-routing devices get one info-severity `routing` finding each; duplicate IP addresses get an `address`-scope finding.
- **Missing pieces:** added `apply_fixes_route` (approved-subset application with the original preserved as diff base and re-review of the partial result), `automation_full_workflow` proposal route, and synced the root `templates/` set plus `static/style.css` from the package copies.

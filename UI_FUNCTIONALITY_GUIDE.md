# UI FUNCTIONALITY GUIDE — Network Sentinel (beginner friendly)

This guide explains what each sidebar item and important control does, when to use it, what input it needs, and what to expect. No actual configuration is ever pushed to real equipment.

## Sidebar pages

### Dashboard
- **What it does:** shows summary metrics (unresolved alerts, MTTD/MTTR, false-positive rate) computed from your alerts.
- **When to use:** first page after login, to see overall health.
- **Input:** none.
- **Output:** metric cards. **Limit:** metrics reflect stored alerts only.

### Configuration (Change Safety Console)
- **What it does:** paste or upload a device configuration, validate it line-by-line, see risk, and review safe corrections before creating anything.
- **When to use:** before adding a network/device, to catch mistakes safely.
- **Input:** paste text into the big editor (Ctrl+V works) or upload a file.
- **Controls:**
  - **Check Change Safety** — parses and validates; shows Risk Review, Line-by-Line Validation, Fix Review, Before/After Diff.
  - **Clear** — empties the editor.
  - **Copy Corrected** — copies the corrected config (shows "Copied!").
  - **Create Network / Create Device / Create Network with all N detected devices** — persists only after review.
- **Output:** validation results + create forms.
- **Limit:** only one verified-safe auto-fix exists (Cisco `interface range` spacing). Other issues are explained, never auto-filled with invented values.

### Devices
- **What it does:** lists your devices. **When:** to browse or open a device. **Input:** none. **Output:** device list.

### Topology
- **What it does:** visual map of a network's devices and links; create/inspect/delete connections; run simulation.
- **When:** after creating a network. **Input:** select a network; add links with interface names.
- **Output:** diagram + link list + simulation results. **Limit:** internal deterministic model, not packet-accurate.

### Security Auditor
- **What it does:** scans configs for issues (Telnet, default SNMP community, permissive ACLs) and lets you mark findings reviewed.
- **When:** to check security posture. **Input:** click Run Audit. **Output:** findings list.

### Automation
- **What it does:** choose Disabled / Semi / Full mode, run a mode-aware analysis, and approve/reject proposed actions.
- **When:** to review automation proposals. **Input:** select mode, Save, then **Run Analysis Now**.
- **Behavior by mode:** Disabled = no-op; Semi = propose only; Full = propose + auto-run permitted low-risk (none by default).
- **Output:** pending approvals with Approve/Reject; execution history.
- **Limit:** **no real remediation executors exist**; approving an unimplemented action is recorded as **failed**, never "executed".

### Monitoring
- **What it does:** shows optional TShark/Suricata availability and stored monitoring events.
- **When:** to check tool availability. **Input:** none (tools auto-detected). **Output:** status + events. **Limit:** works without TShark/Suricata.

### Snapshots
- **What it does:** save a full network snapshot and restore it (rollback).
- **When:** before risky changes. **Input:** snapshot name. **Output:** saved snapshot; restore returns prior state.

### Logs
- **What it does:** lists your action history. **Input:** none. **Output:** log rows.

### Alerts
- **What it does:** lists alerts; resolve them. **Input:** none. **Output:** alert list; metrics update.

### Settings
- **What it does:** persist backup interval, automation mode, monitoring toggles, alert threshold.
- **When:** to configure behavior. **Input:** change fields, Save. **Output:** saved settings (persist after restart).

### Guide
- **What it does:** built-in getting-started help. **Input:** none.

## Key controls explained
- **Check Change Safety:** validates the pasted config; nothing is saved yet.
- **Run Analysis Now (Automation):** Disabled=no-op, Semi=propose, Full=propose+auto-run permitted.
- **Approve / Reject:** server-side gated; Approve on an unimplemented action → failed (honest).
- **Copy Corrected:** copies corrected config with a fallback if the Clipboard API is blocked.
- **Save Mode / Save (Settings):** persists to the database (survives restart).
- **Create Network with all N detected devices:** creates the network plus every detected device with its full config.

## Copy/paste
- The configuration editor supports Ctrl+A, Ctrl+C, Ctrl+V normally. No field is read-only. The "Copy Corrected" button has a fallback and feedback.
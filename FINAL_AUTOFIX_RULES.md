# FINAL AUTOFIX RULES — Network Sentinel

The Auto-Fix engine is driven by a single rule table (`ERROR_FIXES` in
`network_core.py`). Each rule declares a vendor, a `check(line)` predicate, an
`error`/`reason`, a `severity`, a `category`, a `risk`, and either a real `fix`
function or `fix: None` plus a `needs` string describing what information is
required. A rule only produces a correction when the fix is **provably safe and
deterministic** — it never invents IP addresses, subnet masks, VLAN IDs, routes,
ACL entries, credentials, or design decisions.

Every proposed correction is shown with the original line, the proposed line,
the reason, the category, and the risk. The user approves or rejects each item
independently; approved fixes are applied to a working configuration that is
re-parsed and re-validated before it can be used to create a device or network.

## Implemented correction rules (safe, deterministic)

| Rule id | Vendor | Category | Severity | Trigger (original) | Correction (proposed) | Risk |
|---|---|---|---|---|---|---|
| `cisco-if-range-spacing` | Cisco | syntax | error | `interface range GigabitEthernet0/0/1-24` | `interface range GigabitEthernet0/0/1 - 24` | low |
| `cisco-if-range-abbrev` | Cisco | syntax | info | `interface range Gi0/1-24` | `interface range GigabitEthernet0/1 - 24` | low |
| `cisco-if-abbrev` | Cisco | syntax | info | `interface Gi0/1` | `interface GigabitEthernet0/1` | low |
| `cisco-ip-cidr-to-mask` | Cisco | syntax | error | `ip address 192.168.1.1/24` | `ip address 192.168.1.1 255.255.255.0` | low |
| `juniper-ip-mask-to-cidr` | Juniper | syntax | error | `set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.1/255.255.255.0` | `… address 192.168.1.1/24` | low |

### Why each is provably safe
- **Interface abbreviation expansion** (`Gi`→`GigabitEthernet`, `Fa`→`FastEthernet`,
  `Eth`→`Ethernet`, `Se`→`Serial`, `Lo`→`Loopback`, `Tu`→`Tunnel`, `Po`→`Port-channel`,
  `Vl`→`Vlan`): Cisco IOS treats the abbreviation and the full name as the *same*
  interface. Only unambiguous, well-known abbreviations are mapped; unknown names
  (e.g. `Foo0/1`) are left untouched.
- **Interface-range spacing / abbreviation in ranges**: the dash form is
  normalized to ` - ` and abbreviated endpoints are expanded. If either endpoint
  cannot be parsed into a valid interface, the line is returned unchanged.
- **CIDR ↔ dotted mask**: the conversion is a pure numeric transformation
  (`/24` ↔ `255.255.255.0`). Masks are validated as contiguous; a non-contiguous
  or out-of-range value is left unchanged.

## Unfixable problems (no safe automatic value)

These are reported with an explicit explanation and, where applicable, a `needs`
hint. They are **never** auto-filled.

| Vendor | Problem | Why it is not auto-corrected | Information needed |
|---|---|---|---|
| Cisco | `ip address 10.0.0.1` (missing mask) | Any mask would be invented | the intended subnet mask |
| Huawei | `ip address 10.0.0.1` (missing mask) | Any mask would be invented | the intended subnet mask |
| Huawei | `port trunk allow-pass vlan` (missing list) | VLAN IDs would be invented | the allowed VLAN list |
| Juniper | `… address 10.0.0.1` (missing prefix) | Prefix length would be invented | the intended prefix (e.g. /24) |
| Juniper | `set …` / `delete …` outside a `set` context | Cannot infer the hierarchy | a valid `set`/`delete` hierarchy line |
| Juniper | `root-login allow` | Security design decision | an explicit hardening decision |
| Any | `snmp-server community <x>` (missing access level) | `ro`/`rw` is a design decision | the access level (read/write) |

## Review, approval, and application flow
1. **Detect & classify** — `parse_network_config` classifies each line as
   syntax / missing_parameter / invalid_value / unsupported_command / warning and
   records per-line `fix_meta` (rule id, category, reason, risk, original,
   suggested).
2. **Review** — `build_fix_review` renders one item per available rule with the
   original line, proposed line, reason, category, and risk.
3. **Approve / reject** — the Fix Review panel (`templates/configuration.html`)
   shows a checkbox per item (all checked by default). The user unchecks any item
   to reject it.
4. **Apply** — `POST /configuration/apply_fixes` applies only the approved line
   numbers to a working configuration, preserving the original as the diff base.
5. **Re-parse & validate** — the working configuration is re-parsed; if it is
   still `blocked` the user is warned and nothing is created. The review hash is
   recomputed so creation only accepts the exact reviewed text.
6. **Create** — the corrected/working configuration is stored per device; the
   original is preserved for the Before/After diff and change snapshot.

## Safety guarantees
- No value is invented; unsupported commands are preserved verbatim and reported.
- Corrections that remain invalid or blocked are rejected at creation time.
- The review hash rejects any configuration that was not reviewed or was changed
  after review.

## Evidence
- Unit tests: `tests/test_autofix_engine.py` (rule coverage, unfixable path,
  metadata, per-item apply, still-blocked rejection, corrected-config stability).
- Browser: `e2e_full` (multi-rule fix review, reject one item, apply, create
  device from corrected config) — 26/26 checks, 0 console errors.
- Full suite: 310 tests OK.
"""Deterministic, offline network simulation for Network Sentinel.

The engine only looks at data Network Sentinel already stores: devices, the
configuration text saved for each device, and the topology links the user drew.
It never contacts real equipment, never pushes configuration, and it does not
pretend to be a full Cisco, Huawei or Juniper operating system.

Simulated today
---------------
* interface addressing (``ip address``, ``address a.b.c.d/len``)
* interface administrative state (``shutdown`` / ``no shutdown`` / ``disable``)
* layer-2 pass-through for switchports with an access VLAN
* on-link IPv4 forwarding between directly connected subnets
* static route validation (next hop must be reachable)
* numbered and named standard/extended ACLs applied with ``ip access-group``
* reachability between every pair of devices

Reported as unsupported (never claimed as simulated)
----------------------------------------------------
dynamic routing (OSPF/EIGRP/BGP/RIP), NAT, first-hop redundancy, DHCP service,
spanning tree, VTP, EtherChannel, tunnels, firewall zones and policy routing.
"""

import ipaddress
import re

ENGINE_NAME = 'network-sentinel-internal'
ENGINE_VERSION = 1
MAX_RANGE_EXPANSION = 64

INTERFACE_PREFIX_ALIASES = (
    ('tengigabitethernet', 'te'),
    ('gigabitethernet', 'gi'),
    ('fastethernet', 'fa'),
    ('ethernet', 'eth'),
    ('port-channel', 'po'),
    ('loopback', 'lo'),
    ('serial', 'se'),
    ('tunnel', 'tu'),
    ('vlanif', 'vlanif'),
    ('vlan', 'vlan'),
    ('management', 'mgmt'),
)

# Single-letter abbreviations that users commonly type in topology forms
# (e.g. "G0/0" for GigabitEthernet0/0).  Only applied when the value starts
# with the letter followed by a digit or slash, so "gi0/0" and "fa0/0" are
# left untouched.
SINGLE_LETTER_ALIASES = (
    ('g', 'gi'),
    ('f', 'fa'),
    ('e', 'eth'),
    ('s', 'se'),
    ('p', 'po'),
    ('l', 'lo'),
)

UNSUPPORTED_PATTERNS = (
    (re.compile(r'^router\s+(ospf|eigrp|bgp|rip)\b', re.I), 'dynamic routing'),
    (re.compile(r'^ospf\s+\d+\b', re.I), 'dynamic routing'),
    (re.compile(r'^rip\b', re.I), 'dynamic routing'),
    (re.compile(r'^set\s+protocols\s+(ospf|bgp|rip|isis)\b', re.I), 'dynamic routing'),
    (re.compile(r'^ip\s+nat\b', re.I), 'network address translation'),
    (re.compile(r'^standby\s+\d+\b', re.I), 'first-hop redundancy (HSRP)'),
    (re.compile(r'^vrrp\b', re.I), 'first-hop redundancy (VRRP)'),
    (re.compile(r'^ip\s+dhcp\s+pool\b', re.I), 'DHCP service'),
    (re.compile(r'^dhcp\s+enable\b', re.I), 'DHCP service'),
    (re.compile(r'^spanning-tree\b', re.I), 'spanning tree'),
    (re.compile(r'^stp\b', re.I), 'spanning tree'),
    (re.compile(r'^vtp\b', re.I), 'VTP'),
    (re.compile(r'^channel-group\b', re.I), 'EtherChannel'),
    (re.compile(r'^tunnel\b', re.I), 'tunnels'),
    (re.compile(r'^set\s+firewall\b', re.I), 'firewall filters'),
    (re.compile(r'^zone\b', re.I), 'firewall zones'),
    (re.compile(r'^policy-based-route\b', re.I), 'policy routing'),
    (re.compile(r'^route-policy\b', re.I), 'routing policy'),
)

INTERFACE_RE = re.compile(r'^interface\s+(.+)$', re.I)
INTERFACE_RANGE_RE = re.compile(r'^interface\s+range\s+(.+)$', re.I)
IP_ADDRESS_MASK_RE = re.compile(
    r'^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s*$', re.I
)
IP_ADDRESS_CIDR_RE = re.compile(
    r'^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)/(\d{1,2})\s*$', re.I
)
ACCESS_GROUP_RE = re.compile(r'^ip\s+access-group\s+(\S+)\s+(in|out)\s*$', re.I)
ACCESS_LIST_RE = re.compile(r'^access-list\s+(\d+)\s+(permit|deny)\s+(.+)$', re.I)
NAMED_ACL_RE = re.compile(r'^ip\s+access-list\s+(standard|extended)\s+(\S+)\s*$', re.I)
NAMED_ACL_ENTRY_RE = re.compile(r'^(permit|deny)\s+(.+)$', re.I)
STATIC_ROUTE_RE = re.compile(
    r'^ip\s+route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', re.I
)
DEFAULT_GATEWAY_RE = re.compile(r'^ip\s+default-gateway\s+(\d+\.\d+\.\d+\.\d+)', re.I)
HUAWEI_ROUTE_RE = re.compile(
    r'^ip\s+route-static\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', re.I
)
JUNIPER_ADDRESS_RE = re.compile(
    r'^set\s+interfaces\s+(\S+)\s+unit\s+\d+\s+family\s+inet\s+address\s+(\S+)\s*$', re.I
)
JUNIPER_STATIC_RE = re.compile(
    r'^set\s+routing-options\s+static\s+route\s+(\S+)\s+next-hop\s+(\S+)', re.I
)
JUNIPER_VLAN_RE = re.compile(r'^set\s+vlans\s+(\S+)\s+vlan-id\s+(\d+)', re.I)

HOSTNAME_PATTERNS = (
    re.compile(r'^hostname\s+(\S+)', re.I),
    re.compile(r'^sysname\s+(\S+)', re.I),
    re.compile(r'^set\s+system\s+host-name\s+(\S+)', re.I),
)

# Keywords that end an interface block and belong to global configuration.
GLOBAL_KEYWORDS = (
    'hostname ',
    'sysname ',
    'vlan ',
    'access-list ',
    'ip access-list ',
    'ip route ',
    'ip default-gateway ',
    'ip route-static ',
    'router ',
    'line ',
    'username ',
    'snmp-server ',
    'ntp server ',
    'set system ',
    'set routing-options ',
    'set protocols ',
    'set vlans ',
    'set snmp ',
)


# =============================================================================
# SMALL HELPERS
# =============================================================================

def normalize_interface_name(name):
    """Map vendor spellings onto one comparable key (``Gi0/0`` == ``GigabitEthernet0/0``)."""
    value = re.sub(r'\s+', '', (name or '')).lower()
    for long_name, short_name in INTERFACE_PREFIX_ALIASES:
        if value.startswith(long_name):
            return short_name + value[len(long_name):]
    for short_prefix, full_short in SINGLE_LETTER_ALIASES:
        if value.startswith(short_prefix) and len(value) > len(short_prefix):
            next_char = value[len(short_prefix)]
            if next_char.isdigit() or next_char == '/':
                return full_short + value[len(short_prefix):]
    return value


def _prefix_from_mask(mask):
    try:
        return ipaddress.IPv4Network(f'0.0.0.0/{mask}').prefixlen
    except ValueError:
        return None


def _network_of(address, prefix_length):
    try:
        return str(ipaddress.IPv4Network(f'{address}/{prefix_length}', strict=False))
    except ValueError:
        return None


def _detect_vendor(config_text):
    text = config_text or ''
    if re.search(r'^\s*set\s+', text, re.M) or re.search(r'^\s*commit\s*$', text, re.M):
        return 'juniper'
    if re.search(r'^\s*sysname\s+', text, re.M) or re.search(r'^\s*undo\s+', text, re.M):
        return 'huawei'
    return 'cisco'


def _expand_interface_range(spec):
    """Expand ``GigabitEthernet0/0/1 - 24`` into individual interface names."""
    names = []
    for chunk in spec.split(','):
        part = chunk.strip()
        if not part:
            continue
        match = re.match(
            r'^(?P<prefix>[A-Za-z][A-Za-z-]*)?(?P<start>\d+(?:/\d+)*)\s*-\s*'
            r'(?P<end_prefix>[A-Za-z][A-Za-z-]*)?(?P<end>\d+(?:/\d+)*)$',
            part,
        )
        if not match:
            names.append(part)
            continue

        prefix = match.group('prefix') or ''
        start = match.group('start')
        end = match.group('end')
        base = start.rsplit('/', 1)[0] if '/' in start else ''
        first = int(start.rsplit('/', 1)[-1])
        last = int(end.rsplit('/', 1)[-1])
        if last < first:
            names.append(f'{prefix}{start}')
            continue

        for number in range(first, min(last, first + MAX_RANGE_EXPANSION - 1) + 1):
            names.append(f'{prefix}{base}/{number}' if base else f'{prefix}{number}')
    return names


def _new_interface(name):
    return {
        'name': name,
        'key': normalize_interface_name(name),
        'ip': None,
        'prefix_length': None,
        'network': None,
        'admin_up': True,
        'mode': None,
        'access_vlan': None,
        'trunk_vlans': [],
        'acl_in': None,
        'acl_out': None,
        'description': None,
    }


def _set(interfaces, key, value):
    """Apply one sub-command to every interface currently selected."""
    for entry in interfaces:
        entry[key] = value


def _acl_rule(action, protocol, source, source_wildcard, destination, destination_wildcard,
              line=''):
    return {
        'action': action,
        'protocol': protocol,
        'source': source,
        'source_wildcard': source_wildcard,
        'destination': destination,
        'destination_wildcard': destination_wildcard,
        'line': line,
    }


def _parse_acl_address(tokens, index):
    """Return ``(address, wildcard, next_index)`` for one ACL address operand."""
    if index >= len(tokens):
        return 'any', None, index

    token = tokens[index].lower()
    if token == 'any':
        return 'any', None, index + 1
    if token == 'host' and index + 1 < len(tokens):
        return tokens[index + 1], '0.0.0.0', index + 2

    address = tokens[index]
    if index + 1 < len(tokens) and _looks_like_ipv4(tokens[index + 1]):
        return address, tokens[index + 1], index + 2
    return address, '0.0.0.0', index + 1


def _looks_like_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def build_acl_rule(action, tokens, line=''):
    """Build one ACL rule from the tokens after ``permit``/``deny``."""
    tokens = list(tokens)
    if not tokens:
        return None

    protocol = 'ip'
    index = 0
    if tokens[0].lower() in ('ip', 'tcp', 'udp', 'icmp', 'igmp', 'gre', 'esp'):
        protocol = tokens[0].lower()
        index = 1

    source, source_wildcard, index = _parse_acl_address(tokens, index)
    destination, destination_wildcard, _ = _parse_acl_address(tokens, index)
    return _acl_rule(action, protocol, source, source_wildcard,
                     destination, destination_wildcard, line)


# =============================================================================
# CONFIGURATION PARSING
# =============================================================================

def parse_device_config(config_text, vendor='cisco'):
    """Parse the parts of a device configuration the simulator understands."""
    text = config_text or ''
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (vendor or 'auto') == 'auto':
        vendor = _detect_vendor(text)

    interfaces = {}
    vlans = set()
    static_routes = []
    default_gateway = None
    acls = {}
    unsupported = []
    notes = []
    hostname = None
    current = []
    named_acl = None

    def interface_entry(name):
        key = normalize_interface_name(name)
        if key not in interfaces:
            interfaces[key] = _new_interface(name)
        return interfaces[key]

    for number, line in enumerate(lines, start=1):
        lower = line.lower()

        if lower.startswith('!') or lower.startswith('#') or lower.startswith('//'):
            continue

        for pattern, feature in UNSUPPORTED_PATTERNS:
            if pattern.search(line):
                unsupported.append(
                    {'line': line, 'line_number': number, 'feature': feature}
                )
                break

        for pattern in HOSTNAME_PATTERNS:
            match = pattern.match(line)
            if match:
                hostname = match.group(1)
                break

        range_match = INTERFACE_RANGE_RE.match(line)
        if range_match:
            current = [
                interface_entry(name)
                for name in _expand_interface_range(range_match.group(1))
            ]
            if vendor in ('cisco', 'huawei'):
                _set(current, 'admin_up', False)
            continue

        interface_match = INTERFACE_RE.match(line)
        if interface_match:
            current = [interface_entry(interface_match.group(1).strip())]
            if vendor in ('cisco', 'huawei'):
                _set(current, 'admin_up', False)
            continue

        named_match = NAMED_ACL_RE.match(line)
        if named_match:
            acl_type, acl_name = named_match.groups()
            acls.setdefault(acl_name, {'type': acl_type.lower(), 'rules': []})
            named_acl = acl_name
            current = []
            continue

        if named_acl and NAMED_ACL_ENTRY_RE.match(line):
            entry_match = NAMED_ACL_ENTRY_RE.match(line)
            rule = build_acl_rule(entry_match.group(1).lower(),
                                  entry_match.group(2).split(), line)
            if rule:
                acls[named_acl]['rules'].append(rule)
            continue

        access_list_match = ACCESS_LIST_RE.match(line)
        if access_list_match:
            number_id, action, remainder = access_list_match.groups()
            acl = acls.setdefault(number_id, {'type': 'standard', 'rules': []})
            if remainder.split()[0].lower() in ('tcp', 'udp', 'icmp', 'ip'):
                acl['type'] = 'extended'
            rule = build_acl_rule(action.lower(), remainder.split(), line)
            if rule:
                acl['rules'].append(rule)
            continue

        if lower.startswith('exit') or lower.startswith('quit') or lower == 'return':
            current = []
            named_acl = None
            continue

        if lower.startswith('vlan ') and not lower.startswith('vlanif'):
            for token in re.split(r'[,\s]+', line.split(None, 1)[1]):
                if token.isdigit():
                    vlans.add(int(token))
            continue

        if lower.startswith(GLOBAL_KEYWORDS):
            current = []

        if not current:
            if not _parse_global_line(
                line, number, interface_entry, static_routes, vlans, notes
            ):
                continue
            if DEFAULT_GATEWAY_RE.match(line):
                default_gateway = DEFAULT_GATEWAY_RE.match(line).group(1)
            continue

        mask_match = IP_ADDRESS_MASK_RE.match(line)
        if mask_match:
            address, mask = mask_match.groups()
            prefix_length = _prefix_from_mask(mask)
            if prefix_length is None:
                notes.append(f'Line {number}: invalid subnet mask {mask}.')
                continue
            for entry in current:
                _assign_address(entry, f'{address}/{prefix_length}', notes, number)
            continue

        cidr_match = IP_ADDRESS_CIDR_RE.match(line)
        if cidr_match:
            cidr = '/'.join(cidr_match.groups())
            for entry in current:
                _assign_address(entry, cidr, notes, number)
            continue

        if lower == 'shutdown':
            _set(current, 'admin_up', False)
            continue
        if lower in ('no shutdown', 'undo shutdown'):
            _set(current, 'admin_up', True)
            continue

        if lower.startswith('description '):
            _set(current, 'description', line.split(None, 1)[1].strip('"'))
            continue

        access_group_match = ACCESS_GROUP_RE.match(line)
        if access_group_match:
            acl_name, direction = access_group_match.groups()
            _set(current, 'acl_in' if direction.lower() == 'in' else 'acl_out', acl_name)
            continue

        switchport_mode = re.match(r'^switchport\s+mode\s+(access|trunk)\s*$', line, re.I)
        if switchport_mode:
            _set(current, 'mode', switchport_mode.group(1).lower())
            continue
        access_vlan = re.match(r'^switchport\s+access\s+vlan\s+(\d+)\s*$', line, re.I)
        if access_vlan:
            _set(current, 'access_vlan', int(access_vlan.group(1)))
            vlans.add(int(access_vlan.group(1)))
            continue
        trunk_vlans = re.match(
            r'^switchport\s+trunk\s+(?:allowed\s+)?vlan\s+(?:add\s+)?(.+)$', line, re.I
        )
        if trunk_vlans:
            _set(current, 'trunk_vlans', _parse_vlan_list(trunk_vlans.group(1)))
            continue
        huawei_link_type = re.match(
            r'^port\s+link-type\s+(access|trunk|hybrid)\s*$', line, re.I
        )
        if huawei_link_type:
            _set(current, 'mode', huawei_link_type.group(1).lower())
            continue
        huawei_default_vlan = re.match(
            r'^port\s+default\s+vlan\s+(\d+)\s*$', line, re.I
        )
        if huawei_default_vlan:
            _set(current, 'access_vlan', int(huawei_default_vlan.group(1)))
            vlans.add(int(huawei_default_vlan.group(1)))
            continue
        huawei_trunk_vlan = re.match(
            r'^port\s+trunk\s+allow-pass\s+vlan\s+(.+)$', line, re.I
        )
        if huawei_trunk_vlan:
            _set(current, 'trunk_vlans', _parse_vlan_list(huawei_trunk_vlan.group(1)))
            continue

    _note_protocol_acls(acls, unsupported)

    for entry in interfaces.values():
        if entry['mode'] in ('access', 'trunk') and not entry['ip']:
            entry['role'] = 'switchport'
        elif entry['ip']:
            entry['role'] = 'routed'
        else:
            entry['role'] = 'unnumbered'

    return {
        'vendor': vendor,
        'hostname': hostname,
        'interfaces': interfaces,
        'vlans': sorted(vlans),
        'static_routes': static_routes,
        'default_gateway': default_gateway,
        'acls': acls,
        'unsupported': unsupported,
        'notes': notes,
    }


def _parse_global_line(line, number, interface_entry, static_routes, vlans, notes):
    """Handle one line that lives outside an ``interface`` block."""
    juniper_address = JUNIPER_ADDRESS_RE.match(line)
    if juniper_address:
        name, address = juniper_address.groups()
        _assign_address(interface_entry(name), address, notes, number)
        return True

    juniper_static = JUNIPER_STATIC_RE.match(line)
    if juniper_static:
        static_routes.append(_static_route(*juniper_static.groups()))
        return True

    juniper_vlan = JUNIPER_VLAN_RE.match(line)
    if juniper_vlan:
        vlans.add(int(juniper_vlan.group(2)))
        return True

    juniper_disable = re.match(r'^set\s+interfaces\s+(\S+)\s+(disable|enable)\s*$', line, re.I)
    if juniper_disable:
        name, state = juniper_disable.groups()
        interface_entry(name)['admin_up'] = state.lower() == 'enable'
        return True

    static_match = STATIC_ROUTE_RE.match(line) or HUAWEI_ROUTE_RE.match(line)
    if static_match:
        network, mask, next_hop = static_match.groups()
        static_routes.append(_static_route(f'{network}/{mask}', next_hop))
        return True

    return bool(DEFAULT_GATEWAY_RE.match(line))


def _static_route(prefix, next_hop):
    try:
        network = ipaddress.IPv4Network(prefix, strict=False)
        return {
            'network': str(network),
            'prefix_length': network.prefixlen,
            'next_hop': next_hop,
            'interface': None if _looks_like_ipv4(next_hop) else next_hop,
        }
    except ValueError:
        return {
            'network': prefix,
            'prefix_length': None,
            'next_hop': next_hop,
            'interface': None,
        }


def _parse_vlan_list(value):
    numbers = []
    for chunk in re.split(r'[,\s]+', value.strip()):
        if not chunk:
            continue
        if '-' in chunk:
            try:
                start, end = chunk.split('-', 1)
                numbers.extend(range(int(start), min(int(end), int(start) + 512 - 1) + 1))
            except ValueError:
                continue
        elif chunk.isdigit():
            numbers.append(int(chunk))
    return sorted(set(numbers))


def _assign_address(entry, cidr, notes, line_number):
    try:
        interface = ipaddress.IPv4Interface(cidr)
    except ValueError:
        notes.append(f'Line {line_number}: invalid address {cidr}.')
        return
    entry['ip'] = str(interface.ip)
    entry['prefix_length'] = interface.network.prefixlen
    entry['network'] = str(interface.network)


# =============================================================================
# SIMULATION
# =============================================================================

def simulate_network(model):
    """Run one deterministic simulation over the stored network model."""
    devices = []
    parsed = {}

    for device in model.get('devices', []):
        config = parse_device_config(device.get('config_text') or '',
                                     device.get('vendor') or 'auto')
        parsed[device['id']] = config
        devices.append({
            'id': device['id'],
            'name': device['name'],
            'vendor': config['vendor'],
            'device_type': device.get('device_type') or 'router',
            'management_ip': device.get('ip_address'),
            'hostname': config['hostname'],
            'primary_ip': _primary_ip(device, config),
            'interfaces': config['interfaces'],
            'static_routes': config['static_routes'],
            'default_gateway': config['default_gateway'],
            'unsupported': config['unsupported'],
            'notes': config['notes'],
        })

    by_id = {device['id']: device for device in devices}
    findings = []
    link_reports = []
    edges = {}

    for link in model.get('links', []):
        source = by_id.get(link.get('source_device_id'))
        target = by_id.get(link.get('target_device_id'))
        if not source or not target:
            findings.append({
                'severity': 'error',
                'scope': 'link',
                'message': 'A topology link references a device that no longer exists.',
            })
            continue

        source_interface = _find_interface(
            parsed[source['id']], link.get('source_interface')
        )
        target_interface = _find_interface(
            parsed[target['id']], link.get('target_interface')
        )

        report = {
            'id': link.get('id'),
            'source': source['name'],
            'target': target['name'],
            'source_device_id': source['id'],
            'target_device_id': target['id'],
            'source_interface': (source_interface or {}).get('name')
            or link.get('source_interface'),
            'target_interface': (target_interface or {}).get('name')
            or link.get('target_interface'),
            'state': 'up',
            'carries_ip': False,
            'reason': None,
        }

        if (link.get('link_status') or 'up').lower() != 'up':
            report['state'] = 'down'
            report['reason'] = 'The link is marked down in the topology.'
        else:
            for side, interface, device in (
                ('source', source_interface, source),
                ('target', target_interface, target),
            ):
                if interface is not None and not interface['admin_up']:
                    report['state'] = 'down'
                    report['reason'] = (
                        f'Interface {interface["name"]} on {device["name"]} '
                        f'is administratively down.'
                    )
                    findings.append({
                        'severity': 'warning',
                        'scope': 'interface',
                        'device': device['name'],
                        'message': (
                            f'{device["name"]} {interface["name"]} is administratively '
                            f'down, so the link to the peer cannot pass traffic.'
                        ),
                    })
                    break

        if report['state'] == 'up':
            kind, reason = _classify_link(source_interface, target_interface)
            report['reason'] = reason
            if kind == 'l3':
                report['carries_ip'] = True
            elif kind in ('subnet-mismatch', 'vlan-mismatch'):
                findings.append({
                    'severity': 'warning',
                    'scope': 'link',
                    'message': (
                        f'The link between {source["name"]} and {target["name"]} '
                        f'is up but cannot pass traffic: {reason}'
                    ),
                })
            elif kind == 'unverified':
                findings.append({
                    'severity': 'info',
                    'scope': 'link',
                    'message': (
                        f'The link between {source["name"]} and {target["name"]} '
                        f'is marked up but {reason} Traffic is simulated as '
                        f'passing because the topology declares the link up.'
                    ),
                })
            if kind in ('l3', 'l2-bridge', 'unverified'):
                edges.setdefault(source['id'], []).append(
                    (target['id'], link, source_interface, target_interface, kind)
                )
                edges.setdefault(target['id'], []).append(
                    (source['id'], link, target_interface, source_interface, kind)
                )

        link_reports.append(report)

    device_reports = [
        _device_report(device, parsed[device['id']], edges, link_reports)
        for device in devices
    ]

    findings.extend(_static_route_findings(devices, edges, link_reports))
    reachability = _reachability_matrix(devices, parsed, edges)

    for entry in reachability:
        if entry['reachable'] or not entry['reason']:
            continue
        if entry.get('status') == 'unknown':
            continue  # the engine could not test this pair, so nothing is claimed
        if not entry['source_ip'] or not entry['target_ip']:
            continue  # reported once per device further down
        findings.append({
            'severity': 'warning',
            'scope': 'reachability',
            'message': (
                f'{entry["source"]} cannot reach {entry["target"]}: '
                f'{entry["reason"]}'
            ),
        })

    for device in device_reports:
        if not device['interfaces']:
            findings.append({
                'severity': 'info',
                'scope': 'device',
                'device': device['name'],
                'message': (
                    f'No interfaces were found in the saved configuration of '
                    f'{device["name"]}, so it could not be simulated.'
                ),
            })
        elif not device['primary_ip']:
            findings.append({
                'severity': 'info',
                'scope': 'device',
                'device': device['name'],
                'message': (
                    f'{device["name"]} has no IP address, so reachability tests '
                    f'skip it.'
                ),
            })

    # Dynamic routing is reported as unsupported, never simulated: say so
    # once per affected device at info severity (never an error).
    for device in device_reports:
        if any(item.get('feature') == 'dynamic routing' for item in device['unsupported']):
            findings.append({
                'severity': 'info',
                'scope': 'routing',
                'device': device['name'],
                'message': (
                    f"{device['name']} uses dynamic routing (OSPF/BGP/RIP/EIGRP), "
                    f"which the internal simulation does not simulate; reachability "
                    f"results are based on interfaces and static routes only."
                ),
            })

    # The same IP address on more than one interface is an addressing error.
    ip_owners = {}
    for device in device_reports:
        for interface in device['interfaces']:
            ip_address = interface.get('ip')
            if ip_address:
                ip_owners.setdefault(ip_address, []).append(
                    f"{device['name']} {interface.get('name', '?')}"
                )
    for ip_address, owners in ip_owners.items():
        if len(owners) > 1:
            findings.append({
                'severity': 'warning',
                'scope': 'address',
                'message': (
                    f'IP address {ip_address} is configured on multiple interfaces: '
                    f'{", ".join(owners)}.'
                ),
            })

    unsupported_features = _collect_unsupported(device_reports)

    return {
        'engine': ENGINE_NAME,
        'engine_version': ENGINE_VERSION,
        'network': model.get('network') or {},
        'devices': device_reports,
        'links': link_reports,
        'reachability': reachability,
        'findings': findings,
        'unsupported_features': unsupported_features,
        'summary': _summary(device_reports, link_reports, reachability, findings),
    }


def _primary_ip(device, config):
    if device.get('ip_address') and _looks_like_ipv4(device['ip_address']):
        return device['ip_address']
    for entry in config['interfaces'].values():
        if entry['ip']:
            return entry['ip']
    return None


def _find_interface(config, name):
    if not name:
        return None
    return config['interfaces'].get(normalize_interface_name(name))


def _classify_link(source_interface, target_interface):
    if source_interface is None and target_interface is None:
        return 'unverified', 'Neither interface is described in the configurations.'
    if source_interface is None or target_interface is None:
        return 'unverified', 'One interface is not described in the configurations.'

    source_vlan = _link_vlan(source_interface)
    target_vlan = _link_vlan(target_interface)
    if source_vlan is not None and target_vlan is not None and source_vlan != target_vlan:
        return 'vlan-mismatch', (
            f'VLAN mismatch: {source_interface["name"]} uses VLAN {source_vlan}, '
            f'{target_interface["name"]} uses VLAN {target_vlan}.'
        )

    if source_interface['ip'] and target_interface['ip']:
        if source_interface['network'] == target_interface['network']:
            return 'l3', None
        return 'subnet-mismatch', (
            f'{source_interface["name"]} is {source_interface["network"]} but '
            f'{target_interface["name"]} is {target_interface["network"]}.'
        )

    return 'l2-bridge', 'Layer-2 segment; at least one side has no IP address.'


def _link_vlan(interface):
    if interface['access_vlan'] is not None:
        return interface['access_vlan']
    if interface['trunk_vlans']:
        return tuple(interface['trunk_vlans'])
    return None


def _device_report(device, config, edges, link_reports):
    interface_rows = []
    for entry in config['interfaces'].values():
        interface_rows.append({
            'name': entry['name'],
            'ip': entry['ip'],
            'prefix_length': entry['prefix_length'],
            'network': entry['network'],
            'admin_up': entry['admin_up'],
            'role': entry['role'],
            'mode': entry['mode'],
            'access_vlan': entry['access_vlan'],
            'trunk_vlans': entry['trunk_vlans'],
            'acl_in': entry['acl_in'],
            'acl_out': entry['acl_out'],
            'description': entry['description'],
        })

    linked = len(edges.get(device['id'], []))
    if not interface_rows:
        status = 'unknown'
    elif any(entry['admin_up'] for entry in interface_rows):
        status = 'up'
    else:
        status = 'down'

    return {
        'id': device['id'],
        'name': device['name'],
        'vendor': device['vendor'],
        'device_type': device['device_type'],
        'hostname': device['hostname'],
        'primary_ip': device['primary_ip'],
        'management_ip': device['management_ip'],
        'status': status,
        'linked_links': linked,
        'interfaces': interface_rows,
        'static_routes': device['static_routes'],
        'default_gateway': device['default_gateway'],
        'unsupported': device['unsupported'],
        'notes': device['notes'],
    }


def _static_route_findings(devices, edges, link_reports):
    findings = []
    for device in devices:
        connected = {
            entry['network']
            for entry in device['interfaces'].values()
            if entry['ip'] and entry['admin_up']
        }
        for route in device['static_routes']:
            next_hop = route.get('next_hop')
            if not next_hop or not _looks_like_ipv4(next_hop):
                findings.append({
                    'severity': 'info',
                    'scope': 'route',
                    'device': device['name'],
                    'message': (
                        f'Static route {route.get("network")} points at '
                        f'{next_hop}; interface next hops are not simulated.'
                    ),
                })
                continue
            reachable = any(
                entry['ip']
                and entry['admin_up']
                and entry['network'] in connected
                and _same_subnet(entry['ip'], next_hop, entry['network'])
                for entry in device['interfaces'].values()
            )
            if not reachable:
                findings.append({
                    'severity': 'warning',
                    'scope': 'route',
                    'device': device['name'],
                    'message': (
                        f'{device["name"]} has static route {route.get("network")} '
                        f'via {next_hop}, but {next_hop} is not in a connected '
                        f'subnet, so the route has no valid next hop.'
                    ),
                })
    return findings


def _same_subnet(address, other, network):
    try:
        return ipaddress.IPv4Address(other) in ipaddress.IPv4Network(network, strict=False)
    except ValueError:
        return False


def _reachability_matrix(devices, parsed, edges):
    results = []
    for source in devices:
        for target in devices:
            if source['id'] == target['id']:
                continue
            entry = {
                'source': source['name'],
                'target': target['name'],
                'source_device_id': source['id'],
                'target_device_id': target['id'],
                'source_ip': source['primary_ip'],
                'target_ip': target['primary_ip'],
                'reachable': False,
                'status': 'unreachable',
                'hops': [],
                'reason': None,
            }

            if not source['primary_ip'] or not target['primary_ip']:
                entry['reason'] = 'a device has no IP address to test'
                entry['status'] = 'unknown'
                results.append(entry)
                continue

            path = _find_path(edges, source['id'], target['id'])
            if not path:
                entry['reason'] = _explain_no_path(source, edges)
                results.append(entry)
                continue

            entry['hops'] = [source['name']] + [
                devices_by_id(devices, hop['to_device_id'])['name'] for hop in path
            ]
            entry['reason'], unknown = _acl_denial(
                path, parsed, devices, source['primary_ip'], target['primary_ip']
            )
            entry['reachable'] = entry['reason'] is None
            if unknown:
                entry['status'] = 'unknown'
            elif entry['reachable']:
                entry['status'] = 'reachable'
            results.append(entry)
    return results


def devices_by_id(devices, device_id):
    for device in devices:
        if device['id'] == device_id:
            return device
    return {'name': str(device_id)}


def _find_path(edges, source_id, target_id):
    """Breadth-first search returning the hops after the source device."""
    queue = [(source_id, [])]
    seen = {source_id}
    while queue:
        current, path = queue.pop(0)
        for neighbour, _link, leaving, entering, _kind in edges.get(current, []):
            hop = {
                'from_device_id': current,
                'from_interface': leaving,
                'to_device_id': neighbour,
                'to_interface': entering,
            }
            if neighbour == target_id:
                return path + [hop]
            if neighbour in seen:
                continue
            seen.add(neighbour)
            queue.append((neighbour, path + [hop]))
    return []


def _explain_no_path(source, edges):
    if not edges.get(source['id']):
        return 'there is no usable link from this device'
    return 'the subnets along the available links do not line up'


def _acl_denial(path, parsed, devices, source_ip, target_ip):
    """Return ``(reason, unknown)`` for the ACLs the traffic crosses."""
    for hop in path:
        checks = (
            (hop['from_device_id'], hop['from_interface'], 'acl_out'),
            (hop['to_device_id'], hop['to_interface'], 'acl_in'),
        )
        for device_id, interface, attribute in checks:
            if not interface:
                continue
            acl_name = interface[attribute]
            if not acl_name:
                continue
            acl = parsed[device_id]['acls'].get(acl_name)
            if not acl:
                continue
            decision = evaluate_acl(acl, source_ip, target_ip)
            device_name = devices_by_id(devices, device_id)['name']
            if decision == 'deny':
                return (
                    f'ACL {acl_name} on {device_name} {interface["name"]} '
                    f'denies traffic from {source_ip} to {target_ip}',
                    False,
                )
            if decision == 'unknown':
                return (
                    f'ACL {acl_name} on {device_name} {interface["name"]} has '
                    f'protocol-specific rules that the internal simulation does '
                    f'not test, so traffic from {source_ip} to {target_ip} was '
                    f'not simulated',
                    True,
                )
    return None, False


def evaluate_acl(acl, source_ip, target_ip):
    """Return ``'permit'``, ``'deny'``, ``'unknown'`` or ``None``.

    ``'unknown'`` means the first rule that matches both addresses is
    protocol-specific (tcp/udp/icmp/...), so generic IP traffic cannot be judged
    without pretending that rule is a plain deny or permit.
    """
    for rule in acl.get('rules', []):
        if not _matches(rule['source'], rule['source_wildcard'], source_ip):
            continue
        if not _matches(rule['destination'], rule['destination_wildcard'], target_ip):
            continue
        if rule['protocol'] not in ('ip', None):
            return 'unknown'
        return 'permit' if rule['action'] == 'permit' else 'deny'
    return 'deny' if acl.get('rules') else None


def _note_protocol_acls(acls, unsupported):
    """Report ACLs whose rules are protocol-specific, so they are not tested."""
    for name in sorted(acls):
        for rule in acls[name]['rules']:
            if rule['protocol'] in ('ip', None):
                continue
            unsupported.append({
                'line': rule.get('line') or f'access-list {name}',
                'line_number': 0,
                'feature': (
                    f'ACL {name}: {rule["protocol"]} rules are not simulated, so '
                    'traffic filtered by this ACL is reported as not tested'
                ),
            })
            break


def _matches(address, wildcard, value):
    if address in (None, 'any'):
        return True
    if not _looks_like_ipv4(address) or not _looks_like_ipv4(value):
        return False
    try:
        wildcard_value = ipaddress.IPv4Address(wildcard or '0.0.0.0')
    except ValueError:
        wildcard_value = ipaddress.IPv4Address('0.0.0.0')
    mask = int(ipaddress.IPv4Address('255.255.255.255')) ^ int(wildcard_value)
    return int(ipaddress.IPv4Address(address)) & mask == int(
        ipaddress.IPv4Address(value)
    ) & mask


def _collect_unsupported(device_reports):
    seen = set()
    unsupported = []
    for device in device_reports:
        for item in device['unsupported']:
            key = (device['name'], item['feature'])
            if key in seen:
                continue
            seen.add(key)
            unsupported.append({
                'device': device['name'],
                'feature': item['feature'],
                'line': item['line'],
            })
    return unsupported


def _summary(device_reports, link_reports, reachability, findings):
    pairs = len(reachability)
    reachable = sum(1 for entry in reachability if entry['reachable'])
    unknown = sum(1 for entry in reachability if entry.get('status') == 'unknown')
    return {
        'device_count': len(device_reports),
        'link_count': len(link_reports),
        'links_up': sum(1 for link in link_reports if link['state'] == 'up'),
        'links_down': sum(1 for link in link_reports if link['state'] != 'up'),
        'pairs_tested': pairs,
        'pairs_reachable': reachable,
        'pairs_unknown': unknown,
        'pairs_unreachable': pairs - reachable - unknown,
        'errors': sum(1 for finding in findings if finding['severity'] == 'error'),
        'warnings': sum(1 for finding in findings if finding['severity'] == 'warning'),
    }

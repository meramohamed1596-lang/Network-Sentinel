import re


SAFE_AUTO_RULES = {
    'cisco-if-abbrev',
    'cisco-if-range-spacing',
    'cisco-if-range-abbrev',
    'cisco-ip-cidr-to-mask',
    'juniper-ip-mask-to-cidr',
    'NO_PASSWORD_ENCRYPTION',
}

APPROVAL_REQUIRED_RULES = {
    'TELNET_ENABLED',
    'TELNET_SERVICE',
    'TELNET_SERVER',
    'FTP_SERVER',
    'FTP_SERVICE',
    'HTTP_SERVER',
    'HTTP_SERVER_NO_ACL',
}


def get_remediation_classification(rule_id):
    """Classify a finding rule for remediation handling.

    ``safe_auto`` means the parser itself has a deterministic, value-free
    correction for the finding. ``approval_required`` covers real security
    posture changes that a human must approve. Everything else is ``manual``
    (the auditor can describe the problem but must not invent a fix).
    """
    if rule_id in SAFE_AUTO_RULES:
        return 'safe_auto'
    if rule_id in APPROVAL_REQUIRED_RULES:
        return 'approval_required'
    return 'manual'


def get_remediation_risk(classification):
    return {
        'safe_auto': 'low',
        'approval_required': 'medium',
        'manual': 'high',
    }.get(classification, 'high')


def _detect_vendor(config_text):
    low = (config_text or '').lower()
    if 'set system' in low or 'set interfaces' in low:
        return 'juniper'
    huawei_signals = (
        'sysname',
        'undo ',
        'snmp-agent',
        'stelnet',
        'header login',
        'info-center',
        'smart-link',
        'authenticationscheme',
    )
    if any(signal in low for signal in huawei_signals):
        return 'huawei'
    if re.search(r'^\s*bgp\s+\d+', low, re.M) or re.search(r'^\s*peer\s+\S+\s+as-number', low, re.M):
        return 'huawei'
    return 'cisco'


def _add(findings, vendor, severity, rule_id, title, evidence, line,
         explanation, remediation, confidence=0.85):
    classification = get_remediation_classification(rule_id)
    findings.append({
        'id': f'SEC-{len(findings) + 1}',
        'vendor': vendor,
        'severity': severity,
        'rule_id': rule_id,
        'title': title,
        'evidence': evidence,
        'line': line,
        'explanation': explanation,
        'remediation': remediation,
        'confidence': confidence,
        'status': 'confirmed',
        'remediation_classification': classification,
        'remediation_risk': get_remediation_risk(classification),
        'remediation_auto_fix_available': classification == 'safe_auto',
    })


def analyze_config(config_text, vendor='auto'):
    findings = []
    lines = (config_text or '').splitlines()
    if vendor == 'auto':
        vendor = _detect_vendor(config_text or '')

    # Weak auth: telnet (single finding; negated forms such as
    # "undo telnet server enable" or "delete system services telnet"
    # are disables, not enables, and must not be flagged).
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith(('undo ', 'no ', 'delete ', 'clear ')):
            continue
        if re.search(r'\btelnet\b', stripped, re.I):
            _add(findings, vendor, 'High', 'TELNET_ENABLED', 'Telnet enabled',
                 stripped, i,
                 'Telnet transmits credentials in cleartext.',
                 'Disable Telnet and use SSH.', 0.9)
            break

    # No password encryption
    for i, line in enumerate(lines, 1):
        if re.search(r'no\s+service\s+password-encryption', line, re.I):
            _add(findings, vendor, 'Medium', 'NO_PASSWORD_ENCRYPTION',
                 'Password encryption disabled', line.strip(), i,
                 'Passwords are stored in cleartext or weakly encrypted.',
                 'Enable service password-encryption.', 0.85)

    # FTP server enabled (Huawei/Juniper/Cisco forms)
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith(('undo ', 'no ', 'delete ')):
            continue
        if re.match(r'ftp\s+server\s+enable$', lowered):
            _add(findings, vendor, 'High', 'FTP_SERVER', 'FTP server enabled',
                 stripped, i,
                 'FTP transmits credentials and data in cleartext.',
                 'Disable the FTP server and use SFTP/SCP instead.', 0.9)
            break
        if re.match(r'set\s+system\s+services\s+ftp\b', lowered):
            _add(findings, vendor, 'High', 'FTP_SERVICE', 'FTP service enabled',
                 stripped, i,
                 'FTP transmits credentials and data in cleartext.',
                 'Disable the FTP service and use SFTP/SCP instead.', 0.9)
            break
        if re.search(r'\bftp-server\s+enable\b', lowered):
            _add(findings, vendor, 'High', 'FTP_SERVER', 'FTP server enabled',
                 stripped, i,
                 'FTP transmits credentials and data in cleartext.',
                 'Disable the FTP server and use SFTP/SCP instead.', 0.9)
            break

    # HTTP server enabled without an access control restriction
    lowered_text = (config_text or '').lower()
    http_enabled = bool(
        re.search(r'^\s*http\s+server\s+enable\b', lowered_text, re.M)
        or re.search(r'^\s*ip\s+http\s+server\b', lowered_text, re.M)
        or re.search(r'^\s*set\s+system\s+services\s+http\b', lowered_text, re.M)
    )
    http_restricted = bool(
        re.search(r'http\s+(server\s+)?acl|ip\s+http\s+access-group', lowered_text)
    )
    if http_enabled and not http_restricted:
        for i, line in enumerate(lines, 1):
            if re.search(r'(http\s+server\s+enable|ip\s+http\s+server|set\s+system\s+services\s+http)', line, re.I):
                _add(findings, vendor, 'Medium', 'HTTP_SERVER_NO_ACL',
                     'HTTP server enabled without ACL',
                     line.strip(), i,
                     'The HTTP management server is enabled without an access list restricting who can reach it.',
                     'Restrict the HTTP server with an ACL or disable HTTP and use HTTPS/SSH.', 0.8)
                break

    # Root login allowed over SSH (Juniper)
    for i, line in enumerate(lines, 1):
        if re.search(r'root-login\s+allow\b', line, re.I):
            _add(findings, vendor, 'High', 'ROOT_LOGIN_ALLOWED',
                 'SSH root login allowed', line.strip(), i,
                 'Permitting direct root login over SSH weakens account auditing and invites brute-force attacks.',
                 'Set root-login to deny and use named administrator accounts with sudo.', 0.9)
            break

    # SNMP community public (Cisco form: snmp-server community public ...)
    for i, line in enumerate(lines, 1):
        if re.search(r'snmp.*community\s+public', line, re.I):
            _add(findings, vendor, 'Medium', 'SNMP_PUBLIC',
                 'Default SNMP community', line.strip(), i,
                 'Default SNMP community string is easily guessed.',
                 'Use a strong SNMP community or SNMPv3.', 0.85)

    # SNMP community without authorization (Juniper form)
    for i, line in enumerate(lines, 1):
        if re.search(r'^\s*set\s+snmp\s+community\s+\S+', line, re.I) and 'authorization' not in line.lower():
            _add(findings, vendor, 'Medium', 'SNMP_NO_AUTH',
                 'SNMP community without authorization', line.strip(), i,
                 'The SNMP community is configured without read-only/read-write authorization.',
                 'Add an authorization level to the SNMP community or migrate to SNMPv3.', 0.85)
            break

    # Default SNMP community string (Huawei form: snmp-agent community ...)
    for i, line in enumerate(lines, 1):
        match = re.search(r'snmp-agent\s+community\s+(?:read|write)\s+(\S+)', line, re.I)
        if not match:
            match = re.search(r'snmp-agent\s+community\s+(\S+)\s+(?:read|write)\b', line, re.I)
        if match and match.group(1).lower() in ('public', 'private'):
            _add(findings, vendor, 'Medium', 'SNMP_DEFAULT_COMMUNITY',
                 'Default SNMP community string', line.strip(), i,
                 'The well-known default SNMP community string is configured.',
                 'Use a strong, unique SNMP community string or SNMPv3.', 0.9)
            break

    # Overly permissive ACL any any
    for i, line in enumerate(lines, 1):
        if re.search(r'permit\s+ip\s+any\s+any', line, re.I):
            _add(findings, vendor, 'High', 'ACL_ANY_ANY',
                 'Overly permissive ACL', line.strip(), i,
                 'Allows all traffic.',
                 'Restrict ACL to required sources/destinations.', 0.95)

    # Weak enable password (type 7 or unencrypted)
    for i, line in enumerate(lines, 1):
        if re.search(r'^\s*enable\s+password\s+\S+', line, re.I):
            _add(findings, vendor, 'High', 'WEAK_ENABLE_PASSWORD',
                 'Weak enable password', line.strip(), i,
                 'Enable password uses weak type-7 encryption or is unencrypted.',
                 'Replace enable password with enable secret.', 0.9)

    # VRRP without strong authentication (simple/text auth does not count)
    for i, line in enumerate(lines, 1):
        if re.search(r'^\s*vrrp\s+\d+\b', line, re.I):
            has_md5_auth = any(
                re.search(r'authentication\s+md5', candidate, re.I)
                for candidate in lines[i - 1:min(i + 9, len(lines))]
            )
            if not has_md5_auth:
                _add(findings, vendor, 'High', 'VRRP_NO_AUTH',
                     'VRRP without authentication', line.strip(), i,
                     'VRRP is configured without MD5 authentication, vulnerable to spoofing.',
                     'Configure VRRP MD5 authentication.', 0.85)
            break

    # BGP without authentication (Juniper: set protocols bgp group ... neighbor ...)
    for i, line in enumerate(lines, 1):
        if re.search(r'set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+', line, re.I):
            has_auth = any(
                re.search(r'authentication-key|authentication-type', candidate, re.I)
                for candidate in lines
            )
            if not has_auth:
                _add(findings, vendor, 'High', 'BGP_NO_AUTH',
                     'BGP without authentication', line.strip(), i,
                     'BGP session configured without authentication.',
                     'Configure BGP MD5 authentication for the neighbor.', 0.9)
            break

    # BGP without authentication (Huawei: peer ... as-number ...)
    for i, line in enumerate(lines, 1):
        peer_match = re.match(r'^\s*peer\s+(\S+)\s+as-number\s+\d+', line, re.I)
        if peer_match:
            peer = re.escape(peer_match.group(1))
            has_auth = any(
                re.search(r'^\s*peer\s+' + peer + r'\s+password\b', candidate, re.I)
                for candidate in lines
            )
            if not has_auth:
                _add(findings, vendor, 'High', 'BGP_NO_AUTH',
                     'BGP without authentication', line.strip(), i,
                     'BGP session configured without authentication.',
                     'Configure BGP peer authentication (password).', 0.9)
            break

    # PortFast without BPDU guard
    if 'portfast' in lowered_text and 'bpduguard' not in lowered_text:
        for i, line in enumerate(lines, 1):
            if re.search(r'portfast', line, re.I):
                _add(findings, vendor, 'Medium', 'PORTFAST_NO_BPDUGUARD',
                     'PortFast enabled without BPDU guard', line.strip(), i,
                     'PortFast is enabled without BPDU guard, so a connected switch can disrupt spanning tree.',
                     'Enable spanning-tree bpduguard on PortFast ports.', 0.85)
                break

    # DHCP snooping enabled without VLAN scope / without a trust decision
    has_dhcp_snooping = bool(
        re.search(r'dhcp\s+snooping\s+enable', lowered_text)
        or re.search(r'ip\s+dhcp\s+snooping\b', lowered_text)
    )
    if has_dhcp_snooping and not re.search(r'dhcp\s+snooping\s+vlan', lowered_text):
        _add(findings, vendor, 'Medium', 'DHCP_SNOOPING_NO_VLAN',
             'DHCP snooping has no VLAN scope', 'DHCP snooping enabled without a VLAN scope', None,
             'DHCP snooping is enabled globally but no VLAN is given a snooping scope.',
             'Configure dhcp snooping vlan for the access VLANs.', 0.8)
    if has_dhcp_snooping and not re.search(r'dhcp\s+snooping\s+trust', lowered_text):
        _add(findings, vendor, 'Medium', 'DHCP_SNOOPING_NO_TRUST',
             'DHCP snooping has no trust configuration', 'DHCP snooping enabled without trust', None,
             'No uplink is marked trusted, so legitimate DHCP offers may be blocked or rogue servers trusted implicitly.',
             'Mark uplinks with dhcp snooping trust.', 0.8)

    # Absence findings (only for substantial configs of at least 10 lines,
    # so short snippets and test fragments do not raise speculative findings)
    if len(lines) >= 10:
        text = (config_text or '')
        has_urpf = any(re.search(r'ip\s+verify\s+unicast\s+source\s+reachable-via', l, re.I) for l in lines)
        has_copp = any(re.search(r'(control-plane|service-policy|aaa)', l, re.I) for l in lines)
        has_dhcp = any(re.search(r'(dhcp\s+snooping|ip\s+dhcp\s+snooping)', l, re.I) for l in lines)
        has_stp_guard = any(re.search(r'(bpduguard|bpduprotection|loop-protection|root\s+(primary|secondary))', l, re.I) for l in lines)
        has_port_security = any(re.search(r'(port-security|port\s+protect)', l, re.I) for l in lines)
        has_storm_control = any(re.search(r'storm-control', l, re.I) for l in lines)
        has_8021x = any(re.search(r'(dot1x|802\.1x)', l, re.I) for l in lines)

        if not has_urpf:
            _add(findings, vendor, 'Medium', 'NO_URPF',
                 'Unicast RPF not configured',
                 'No ip verify unicast source reachable-via found', None,
                 'Unicast Reverse Path Forwarding (URPF) is not configured, allowing spoofed source addresses.',
                 'Configure ip verify unicast source reachable-via on interfaces.', 0.75)
        if not has_copp:
            _add(findings, vendor, 'Medium', 'NO_COPP',
                 'Control Plane Policing not configured',
                 'No control plane protection found', None,
                 'Control Plane Policing (CoPP) is not configured, exposing the control plane to DoS.',
                 'Configure control-plane with service policies.', 0.75)
        if not has_dhcp:
            _add(findings, vendor, 'Medium', 'NO_DHCP_SNOOPING',
                 'DHCP snooping not configured',
                 'No dhcp snooping found', None,
                 'DHCP snooping is not enabled, allowing rogue DHCP servers.',
                 'Enable DHCP snooping on access ports.', 0.75)
        if not has_stp_guard:
            _add(findings, vendor, 'Medium', 'NO_STP_GUARD',
                 'STP guard not configured',
                 'No BPDU guard or root guard found', None,
                 'Spanning Tree guards are not configured, allowing STP manipulation attacks.',
                 'Enable BPDU guard on access ports.', 0.7)
        if not has_port_security:
            _add(findings, vendor, 'Medium', 'NO_PORT_SECURITY',
                 'Port security not configured',
                 'No port security found', None,
                 'Port security is not enabled, allowing MAC flooding attacks.',
                 'Enable port security on access ports.', 0.7)
        if not has_storm_control:
            _add(findings, vendor, 'Low', 'NO_STORM_CONTROL',
                 'Storm control not configured',
                 'No storm control found', None,
                 'Storm control is not configured, allowing broadcast/multicast storms.',
                 'Configure storm control on interfaces.', 0.65)
        if not has_8021x:
            _add(findings, vendor, 'Medium', 'NO_8021X_ON_ACCESS',
                 '802.1X not enabled on access ports',
                 'No 802.1X authentication found', None,
                 '802.1X port-based authentication is not enabled on access ports.',
                 'Enable 802.1X on access ports.', 0.7)

    return findings

import re

# Read network_core.py
with open('network_core.py', 'r') as f:
    content = f.read()

# --- Add missing Cisco global patterns ---
cisco_global_additions = [
    "        {'pattern': r'^router\\s+bgp\\s+\\d+$', 'desc': 'Enter BGP process', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^neighbor\\s+\\S+\\s+remote-as\\s+\\d+$', 'desc': 'Configure BGP neighbor', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^neighbor\\s+\\S+\\s+password\\s+\\S+$', 'desc': 'BGP neighbor authentication', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^neighbor\\s+\\S+\\s+description\\s+.+$', 'desc': 'BGP neighbor description', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^address-family\\s+ipv4$', 'desc': 'Enter IPv4 address family', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^address-family\\s+ipv6$', 'desc': 'Enter IPv6 address family', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^exit-address-family$', 'desc': 'Exit address family', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^network\\s+\\d+\\.\\d+\\.\\d+\\.\\d+\\s+mask\\s+\\S+$', 'desc': 'BGP network with mask', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^bgp\\s+log-neighbor-changes$', 'desc': 'BGP log neighbor changes', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^no\\s+synchronization$', 'desc': 'Disable BGP synchronization', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^area\\s+\\d+\\s+authentication$', 'desc': 'OSPF area authentication', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^area\\s+\\d+\\s+authentication\\s+message-digest$', 'desc': 'OSPF MD5 authentication', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^area\\s+\\d+\\s+range\\s+\\S+$', 'desc': 'OSPF area range', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^passive-interface\\s+default$', 'desc': 'OSPF passive interface default', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^passive-interface\\s+\\S+$', 'desc': 'OSPF passive interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^timers\\s+\\d+\\s+\\d+$', 'desc': 'OSPF timers', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^auto-cost\\s+reference-bandwidth\\s+\\d+$', 'desc': 'OSPF auto-cost', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^dot1x\\s+system-auth-control$', 'desc': 'Enable 802.1X', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^aaa\\s+new-model$', 'desc': 'Enable AAA', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^aaa\\s+authentication\\s+login\\s+default\\s+\\S+.*$', 'desc': 'AAA login authentication', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^aaa\\s+authorization\\s+exec\\s+default\\s+local$', 'desc': 'AAA exec authorization', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^aaa\\s+accounting\\s+exec\\s+default\\s+start-stop\\s+group\\s+\\S+$', 'desc': 'AAA accounting', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+inspect\\s+name\\s+\\S+\\s+\\S+$', 'desc': 'CBAC inspection rule', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^zone\\s+security\\s+\\S+$', 'desc': 'Security zone', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^zone-pair\\s+security\\s+\\S+\\s+source\\s+\\S+\\s+destination\\s+\\S+$', 'desc': 'Zone pair', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^class-map\\s+type\\s+inspect\\s+match-any\\s+\\S+$', 'desc': 'Inspect class map', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^policy-map\\s+type\\s+inspect\\s+\\S+$', 'desc': 'Inspect policy map', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^spanning-tree\\s+mode\\s+(pvst|rapid-pvst|mst)$', 'desc': 'STP mode', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^spanning-tree\\s+vlan\\s+\\d+\\s+priority\\s+\\d+$', 'desc': 'STP VLAN priority', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^vtp\\s+mode\\s+(server|client|transparent|off)$', 'desc': 'VTP mode', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^vtp\\s+domain\\s+\\S+$', 'desc': 'VTP domain', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^vtp\\s+password\\s+\\S+$', 'desc': 'VTP password', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^vtp\\s+pruning$', 'desc': 'VTP pruning', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^vtp\\s+version\\s+\\d+$', 'desc': 'VTP version', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^cdp\\s+run$', 'desc': 'CDP enabled', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^no\\s+cdp\\s+run$', 'desc': 'CDP disabled', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^cdp\\s+timer\\s+\\d+$', 'desc': 'CDP timer', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^cdp\\s+holdtime\\s+\\d+$', 'desc': 'CDP holdtime', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^lldp\\s+run$', 'desc': 'LLDP enabled', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^no\\s+lldp\\s+run$', 'desc': 'LLDP disabled', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^lldp\\s+timer\\s+\\d+$', 'desc': 'LLDP timer', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+dhcp\\s+snooping\\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+verify\\s+source$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+device\\s+tracking$', 'desc': 'IP device tracking', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+source-guard\\s+.+$', 'desc': 'IP source guard policy', 'category': 'security', 'severity': 'verified'},",
]

last_global_pattern = r"""        {'pattern': r'^ip\\s+tcp\\s+keepalive\\s+in\\s+\\d+$', 'desc': 'TCP keepalive', 'category': 'system', 'severity': 'verified'},
    ],"""
replacement = last_global_pattern + '\n' + '\n'.join(cisco_global_additions) + '\n    ],'
content = content.replace(last_global_pattern, replacement)

# --- Add Cisco interface additions ---
cisco_interface_additions = [
    "        {'pattern': r'^ip\\s+verify\\s+unicast\\s+source\\s+reachable-via\\s+(rx|any)$', 'desc': 'URPF check', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+dhcp\\s+snooping\\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+verify\\s+source$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+(broadcast|multicast|unicast)\\s+level\\s+\\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+action\\s+(shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^dot1x\\s+port-control\\s+(auto|force-authorized|force-unauthorized)$', 'desc': '802.1X port control', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^authentication\\s+open$', 'desc': 'Authentication open', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^authentication\\s+port-control\\s+auto$', 'desc': 'Authentication port control', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^mab$', 'desc': 'MAC authentication bypass', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^spanning-tree\\s+portfast$', 'desc': 'PortFast', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^spanning-tree\\s+bpduguard\\s+enable$', 'desc': 'BPDU guard', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^service-policy\\s+input\\s+\\S+$', 'desc': 'Input service policy', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^service-policy\\s+output\\s+\\S+$', 'desc': 'Output service policy', 'category': 'security', 'severity': 'verified'},",
]

last_interface_pattern = r"""        {'pattern': r'^mtu\\s+\\d+$', 'desc': 'Set MTU', 'category': 'interface', 'severity': 'verified'},
    ],"""
replacement = last_interface_pattern + '\n' + '\n'.join(cisco_interface_additions) + '\n    ],'
content = content.replace(last_interface_pattern, replacement)

# --- Add Cisco vlan additions ---
cisco_vlan_additions = [
    "        {'pattern': r'^vtp\\s+mode\\s+(server|client|transparent)$', 'desc': 'VTP mode in VLAN context', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^private-vlan\\s+\\S+$', 'desc': 'Private VLAN', 'category': 'switching', 'severity': 'verified'},",
]

last_vlan_pattern = r"""        {'pattern': r'^interface\\s+Vlan\\d+$', 'desc': 'Enter SVI configuration', 'category': 'switching', 'severity': 'verified'},
    ],
}"""
replacement = last_vlan_pattern + '\n' + '\n'.join(cisco_vlan_additions) + '\n    ],\n}'
content = content.replace(last_vlan_pattern, replacement)

# --- Add Juniper patterns ---
juniper_global_additions = [
    "        {'pattern': r'^set\\s+protocols\\s+vrrp\\s+.+$', 'desc': 'VRRP configuration', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+class-of-service\\s+.+$', 'desc': 'CoS configuration', 'category': 'system', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+firewall\\s+policer\\s+.+$', 'desc': 'Firewall policer', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+firewall\\s+family\\s+inet\\s+filter\\s+\\S+\\s+term\\s+\\S+$', 'desc': 'Firewall filter term', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+firewall\\s+family\\s+inet\\s+filter\\s+\\S+\\s+term\\s+\\S+\\s+then\\s+(accept|reject|discard)$', 'desc': 'Firewall filter action', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+mstp\\s+.+$', 'desc': 'MSTP configuration', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+authentication$', 'desc': 'OSPF authentication', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+stub$', 'desc': 'OSPF stub area', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+type\\s+(external|internal)$', 'desc': 'BGP group type', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+peer-as\\s+\\d+$', 'desc': 'BGP peer AS', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+authentication-key\\s+\\S+$', 'desc': 'BGP authentication key', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-options\\s+autonomous-system\\s+\\d+$', 'desc': 'Autonomous system', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-options\\s+router-id\\s+\\d+\\.\\d+\\.\\d+\\.\\d+$', 'desc': 'Router ID', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ldp\\s+interface\\s+\\S+$', 'desc': 'LDP interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+rsvp\\s+interface\\s+\\S+$', 'desc': 'RSVP interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+mpls\\s+interface\\s+\\S+$', 'desc': 'MPLS interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+security\\s+zones\\s+security-zone\\s+\\S+$', 'desc': 'Security zone', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+security\\s+policies\\s+from-zone\\s+\\S+\\s+to-zone\\s+\\S+\\s+policy\\s+\\S+$', 'desc': 'Security policy', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+vlans\\s+\\S+\\s+vlan-id\\s+\\d+$', 'desc': 'VLAN ID', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+vlans\\s+\\S+\\s+l3-interface\\s+\\S+$', 'desc': 'VLAN L3 interface', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+vlans\\s+\\S+\\s+interface\\s+\\S+$', 'desc': 'VLAN interface', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+switch-options\\s+\\S+', 'desc': 'Switch options', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+stp\\s+.+$', 'desc': 'STP configuration', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+rstp\\s+.+$', 'desc': 'RSTP configuration', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+login\\s+user\\s+\\S+\\s+class\\s+\\S+$', 'desc': 'Login user class', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+ssh\\s+allow\\s+\\S+$', 'desc': 'SSH allow', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+netconf\\s+ssh$', 'desc': 'Netconf over SSH', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+rest$', 'desc': 'REST API', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+dns\\s+\\S+$', 'desc': 'DNS service', 'category': 'management', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+dhcp\\s+local-server\\s+.+$', 'desc': 'DHCP local server', 'category': 'services', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+dhcpv6\\s+local-server\\s+.+$', 'desc': 'DHCPv6 local server', 'category': 'services', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+ntp\\s+authentication\\s+key\\s+\\d+$', 'desc': 'NTP auth key', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+ntp\\s+broadcast\\s+\\S+$', 'desc': 'NTP broadcast', 'category': 'system', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+syslog\\s+file\\s+\\S+\\s+\\S+$', 'desc': 'Syslog file', 'category': 'system', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+syslog\\s+host\\s+\\S+\\s+\\S+$', 'desc': 'Syslog host', 'category': 'system', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+ftp$', 'desc': 'FTP service', 'category': 'management', 'severity': 'warning'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+telnet$', 'desc': 'Telnet service (insecure)', 'category': 'security', 'severity': 'warning'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+web-management\\s+http$', 'desc': 'HTTP management (insecure)', 'category': 'security', 'severity': 'warning'},",
    "        {'pattern': r'^set\\s+system\\s+services\\s+web-management\\s+https$', 'desc': 'HTTPS management', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+security\\s+forwarding-options\\s+family\\s+inet\\s+mpls$', 'desc': 'MPLS forwarding', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-instances\\s+\\S+\\s+instance-type\\s+\\S+$', 'desc': 'Routing instance type', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-instances\\s+\\S+\\s+interface\\s+\\S+$', 'desc': 'Routing instance interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-instances\\s+\\S+\\s+route-distinguisher\\s+\\S+$', 'desc': 'Route distinguisher', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+routing-instances\\s+\\S+\\s+vrf-target\\s+\\S+$', 'desc': 'VRF target', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+neighbor\\s+\\S+\\s+description\\s+.+$', 'desc': 'BGP neighbor description', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+neighbor\\s+\\S+\\s+peer-as\\s+\\d+$', 'desc': 'BGP neighbor peer AS', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+neighbor\\s+\\S+\\s+authentication-key\\s+\\S+$', 'desc': 'BGP neighbor auth key', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+interface\\s+\\S+\\s+authentication$', 'desc': 'OSPF interface auth', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+interface\\s+\\S+\\s+authentication-key\\s+\\S+$', 'desc': 'OSPF interface auth key', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+interface\\s+\\S+\\s+passive$', 'desc': 'OSPF passive interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+nssa$', 'desc': 'OSPF NSSA area', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+area\\s+\\d+\\s+stub\\s+no-summaries$', 'desc': 'OSPF stub no summaries', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+ospf\\s+traceoptions\\s+.+$', 'desc': 'OSPF trace options', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+traceoptions\\s+.+$', 'desc': 'BGP trace options', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+import\\s+\\S+$', 'desc': 'BGP import policy', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+protocols\\s+bgp\\s+group\\s+\\S+\\s+export\\s+\\S+$', 'desc': 'BGP export policy', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+policy-options\\s+policy-statement\\s+\\S+\\s+term\\s+\\S+$', 'desc': 'Policy statement term', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+policy-options\\s+policy-statement\\s+\\S+\\s+term\\s+\\S+\\s+from\\s+.+$', 'desc': 'Policy term from', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+policy-options\\s+policy-statement\\s+\\S+\\s+term\\s+\\S+\\s+then\\s+.+$', 'desc': 'Policy term then', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+mtu\\s+\\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+vlan-id\\s+\\d+$', 'desc': 'Interface VLAN ID', 'category': 'switching', 'severity': 'verified'},",
]

last_juniper_global = r"""        {'pattern': r'^delete\\s+\\S+', 'desc': 'Delete configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^commit$', 'desc': 'Commit configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^rollback\\s+\\d+$', 'desc': 'Rollback configuration', 'category': 'system', 'severity': 'verified'},
    ],"""
replacement = last_juniper_global + '\n' + '\n'.join(juniper_global_additions) + '\n    ],'
content = content.replace(last_juniper_global, replacement)

juniper_interface_additions = [
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+mtu\\s+\\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+vlan-id\\s+\\d+$', 'desc': 'Interface VLAN ID', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+filter\\s+input\\s+\\S+$', 'desc': 'Interface input filter', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+filter\\s+output\\s+\\S+$', 'desc': 'Interface output filter', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+vrrp\\s+\\S+$', 'desc': 'VRRP on interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+vrrp\\s+group\\s+\\d+\\s+virtual-address\\s+\\S+$', 'desc': 'VRRP virtual address', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+vrrp\\s+group\\s+\\d+\\s+authentication-type\\s+\\S+$', 'desc': 'VRRP auth type', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+vrrp\\s+group\\s+\\d+\\s+authentication-key\\s+\\S+$', 'desc': 'VRRP auth key', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+inet\\s+vrrp\\s+group\\s+\\d+\\s+priority\\s+\\d+$', 'desc': 'VRRP priority', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+ethernet-switching\\s+vlan\\s+members\\s+\\S+$', 'desc': 'Ethernet switching VLAN members', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+unit\\s+\\d+\\s+family\\s+ethernet-switching\\s+vlan\\s+native\\s+\\d+$', 'desc': 'Native VLAN', 'category': 'switching', 'severity': 'verified'},",
]

last_juniper_interface = r"""        {'pattern': r'^set\\s+interfaces\\s+\\S+\\s+disable$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
    ],"""
replacement = last_juniper_interface + '\n' + '\n'.join(juniper_interface_additions) + '\n    ],\n}'
content = content.replace(last_juniper_interface, replacement)

# --- Add Huawei patterns ---
huawei_global_additions = [
    "        {'pattern': r'^bgp\\s+\\d+$', 'desc': 'Enter BGP process', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^peer\\s+\\S+\\s+as-number\\s+\\d+$', 'desc': 'BGP peer AS number', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^peer\\s+\\S+\\s+password\\s+\\S+$', 'desc': 'BGP peer authentication', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^peer\\s+\\S+\\s+description\\s+.+$', 'desc': 'BGP peer description', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^peer\\s+\\S+\\s+connect-interface\\s+\\S+$', 'desc': 'BGP connect interface', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^address-family\\s+ipv4$', 'desc': 'Enter IPv4 address family', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^address-family\\s+ipv6$', 'desc': 'Enter IPv6 address family', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^peer\\s+\\S+\\s+enable$', 'desc': 'Enable BGP peer', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^network\\s+\\d+\\.\\d+\\.\\d+\\.\\d+\\s+\\d+$', 'desc': 'BGP network with mask length', 'category': 'routing', 'severity': 'verified'},",
    "        {'pattern': r'^erps\\s+ring\\s+\\d+$', 'desc': 'ERPS ring', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^control-vlan\\s+\\d+$', 'desc': 'Control VLAN', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^protected-instance\\s+vlan-group\\s+\\d+$', 'desc': 'Protected instance', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^rpl\\s+.+$', 'desc': 'RPL configuration', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^dhcp\\s+snooping\\s+enable$', 'desc': 'DHCP snooping enable', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^dhcp\\s+snooping\\s+vlan\\s+.+$', 'desc': 'DHCP snooping VLAN', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^dhcp\\s+snooping\\s+check\\s+arp\\s+enable$', 'desc': 'DHCP snooping ARP check', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^dhcp\\s+snooping\\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^smart-link\\s+group\\s+\\d+$', 'desc': 'Smart-link group', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+\\S+\\s+master$', 'desc': 'Smart-link master port', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+\\S+\\s+slave$', 'desc': 'Smart-link slave port', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^interface\\s+eth-trunk\\d+$', 'desc': 'Ethernet trunk interface', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^mode\\s+(lacp|static)$', 'desc': 'Link aggregation mode', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^lacp\\s+\\S+', 'desc': 'LACP configuration', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+enable$', 'desc': 'STP enable', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+mode\\s+(stp|rstp|mstp)$', 'desc': 'STP mode', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+root\\s+primary$', 'desc': 'STP root primary', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+root\\s+secondary$', 'desc': 'STP root secondary', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+bpduprotection$', 'desc': 'STP BPDU protection', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+edged-port\\s+enable$', 'desc': 'STP edge port', 'category': 'switching', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+loop-protection$', 'desc': 'STP loop protection', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+tc-protection$', 'desc': 'STP TC protection', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^stp\\s+tc-protection\\s+threshold\\s+\\d+$', 'desc': 'STP TC threshold', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+protect\\s+\\S+$', 'desc': 'Port protection', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+isolate$', 'desc': 'Port isolation', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+(broadcast|multicast|unicast)\\s+level\\s+\\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+action\\s+(block|shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+source-guard\\s+\\S+$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^arp\\s+snooping\\s+enable$', 'desc': 'ARP snooping', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^arp\\s+anti-spoofing\\s+enable$', 'desc': 'ARP anti-spoofing', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+verify\\s+unicast\\s+source\\s+reachable-via\\s+(rx|any)$', 'desc': 'URPF', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^local-user\\s+\\S+\\s+password\\s+\\S+$', 'desc': 'Local user password', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^local-user\\s+\\S+\\s+privilege\\s+\\d+$', 'desc': 'Local user privilege', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^authentication-scheme\\s+\\S+$', 'desc': 'Authentication scheme', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^authorization-scheme\\s+\\S+$', 'desc': 'Authorization scheme', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^accounting-scheme\\s+\\S+$', 'desc': 'Accounting scheme', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^domain\\s+\\S+$', 'desc': 'Domain', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^undo\\s+ip\\s+http\\s+secure-server$', 'desc': 'Disable HTTPS', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^ip\\s+http\\s+secure-server$', 'desc': 'HTTPS server', 'category': 'security', 'severity': 'verified'},",
]

last_huawei_global = r"""        {'pattern': r'^ip\\s+http\\s+server$', 'desc': 'HTTP server enabled (insecure)', 'category': 'security', 'severity': 'warning'},
    ],"""
replacement = last_huawei_global + '\n' + '\n'.join(huawei_global_additions) + '\n    ],'
content = content.replace(last_huawei_global, replacement)

huawei_interface_additions = [
    "        {'pattern': r'^ip\\s+verify\\s+unicast\\s+source\\s+reachable-via\\s+(rx|any)$', 'desc': 'URPF', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+protect\\s+\\S+$', 'desc': 'Port protection', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^port\\s+isolate$', 'desc': 'Port isolation', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+(broadcast|multicast|unicast)\\s+level\\s+\\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^storm-control\\s+action\\s+(block|shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},",
    "        {'pattern': r'^duplex\\s+(full|half|auto)$', 'desc': 'Duplex mode', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^speed\\s+\\d+$', 'desc': 'Interface speed', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^mtu\\s+\\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^flow-stat\\s+enable$', 'desc': 'Flow statistics', 'category': 'interface', 'severity': 'verified'},",
    "        {'pattern': r'^snmp-agent\\s+trap\\s+enable$', 'desc': 'SNMP trap enable', 'category': 'management', 'severity': 'verified'},",
]

last_huawei_interface = r"""        {'pattern': r'^ip\\s+address\\s+\\d+\\.\\d+\\.\\d+\\.\\d+$', 'desc': 'IP address missing subnet mask', 'category': 'interface', 'severity': 'error'},
    ],
}"""
replacement = last_huawei_interface + '\n' + '\n'.join(huawei_interface_additions) + '\n    ],\n}'
content = content.replace(last_huawei_interface, replacement)

with open('network_core.py', 'w') as f:
    f.write(content)

print("Done adding patterns to network_core.py")

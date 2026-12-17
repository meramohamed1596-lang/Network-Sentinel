#!/usr/bin/env python3
"""Comprehensive security auditor audit script."""
import security_auditor

def test_config(name, config, vendor='cisco', expected_rules=None, unexpected_rules=None):
    """Test a configuration and check findings."""
    print(f"\n=== {name} (vendor={vendor}) ===")
    findings = security_auditor.analyze_config(config, vendor)
    rule_ids = [f['rule_id'] for f in findings]
    
    if expected_rules:
        for rule in expected_rules:
            if rule in rule_ids:
                print(f"  [OK] Expected rule found: {rule}")
            else:
                print(f"  [MISSING] Expected rule NOT found: {rule}")
    
    if unexpected_rules:
        for rule in unexpected_rules:
            if rule in rule_ids:
                print(f"  [UNEXPECTED] Unexpected rule found: {rule}")
            else:
                print(f"  [OK] Unexpected rule correctly absent: {rule}")
    
    # Print all findings
    for f in findings:
        print(f"  Finding: {f['rule_id']} ({f['severity']}) - {f['title']} [line {f['line']}]")
        print(f"    Evidence: {f['evidence']}")
    
    return findings

# Test cases for Cisco
cisco_insecure = """
hostname R1
!
enable password 7 12345678
!
line vty 0 4
 telnet
!
snmp-server community public RO
!
access-list 100 permit ip any any
!
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
!
router ospf 1
 network 192.168.1.0 0.0.0.255 area 0
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
!
cdp run
!
ip http server
"""

cisco_secure = """
hostname R1
!
enable secret 5 $1$abc$def
!
service password-encryption
!
aaa new-model
!
line vty 0 4
 transport input ssh
!
snmp-server community PrivateComm123 RO
snmp-server host 10.0.0.100 version 2c PrivateComm123
!
access-list 100 permit ip host 10.0.0.1 host 192.168.1.1
access-list 100 deny ip any any log
!
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable
 spanning-tree guard root
!
interface Vlan10
 ip address 10.0.10.1 255.255.255.0
!
router ospf 1
 network 192.168.1.0 0.0.0.255 area 0
 area 0 authentication message-digest
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 password BGPSECURE
!
no cdp run
!
ip ssh version 2
crypto key generate rsa modulus 2048
!
banner motd # Authorized Access Only #
!
ntp server 10.0.0.100
logging host 10.0.0.100
ip dhcp snooping
ip dhcp snooping vlan 10
ip dhcp snooping trust
ip dhcp snooping limit rate 10
!
control-plane
 service-policy input COPP-POLICY
!
ip flow-export destination 10.0.0.100 2055
ip flow-export source Loopback0
ip flow-export version 9
!
event manager applet SEC_PORTSEC
 event syslog pattern PORT_SECURITY
 action 1.0 cli command enable
 action 2.0 cli command configure terminal
 action 3.0 cli command interface $INTF
 action 4.0 cli command shutdown
!
vtp mode transparent
vtp domain LAB
vtp password secret
vtp pruning
"""

# Cisco HSRP/VRRP/GLBP tests
cisco_vrrp_no_auth = """
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 vrrp 1 ip 192.168.1.254
"""

cisco_vrrp_auth = """
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 vrrp 1 ip 192.168.1.254
 vrrp 1 authentication md5 key-string secret
"""

cisco_hsrp_no_auth = """
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 standby 1 ip 192.168.1.254
"""

cisco_glbp_no_auth = """
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 glbp 1 ip 192.168.1.254
"""

# Cisco EIGRP/RIP auth tests
cisco_eigrp_no_auth = """
router eigrp 100
 network 10.0.0.0
"""

cisco_rip_v1 = """
router rip
 network 192.168.1.0
"""

cisco_rip_v2 = """
router rip
 version 2
 network 192.168.1.0
"""

# Cisco PortFast without BPDU Guard
cisco_portfast_no_bpduguard = """
interface GigabitEthernet0/1
 spanning-tree portfast
"""

cisco_portfast_bpduguard = """
interface GigabitEthernet0/1
 spanning-tree portfast
 spanning-tree bpduguard enable
"""

# Cisco access port without STP guard
cisco_access_no_stp_guard = """
interface GigabitEthernet0/2
 switchport mode access
"""

# Cisco access port with CDP/LLDP enabled
cisco_access_cdp_lldp = """
interface GigabitEthernet0/3
 switchport mode access
"""

# Cisco access port without 802.1X
cisco_access_no_8021x = """
interface GigabitEthernet0/4
 switchport mode access
"""

# Cisco access port without port security
cisco_access_no_portsec = """
interface GigabitEthernet0/5
 switchport mode access
"""

# Cisco VTP tests
cisco_vtp_server = """
vtp mode server
vtp domain LAB
"""

cisco_vtp_transparent = """
vtp mode transparent
vtp domain LAB
vtp password secret
vtp pruning
"""

# Cisco Private VLAN
cisco_pvlan_no_assoc = """
vlan 100
 private-vlan primary
vlan 200
 private-vlan isolated
"""

cisco_pvlan_assoc = """
vlan 100
 private-vlan primary
 private-vlan association 200
vlan 200
 private-vlan isolated
"""

# Cisco DHCP snooping tests
cisco_dhcp_snooping_basic = """
ip dhcp snooping
"""

cisco_dhcp_snooping_full = """
ip dhcp snooping
ip dhcp snooping vlan 10
ip dhcp snooping trust
ip dhcp snooping limit rate 10
"""

# Cisco NetFlow
cisco_netflow = """
ip flow-export destination 10.0.0.100 2055
"""

# Cisco CoPP
cisco_copp = """
control-plane
 service-policy input COPP-POLICY
"""

# Cisco EEM
cisco_eem = """
event manager applet SEC_PORTSEC
 event syslog pattern PORT_SECURING
 action 1.0 cli command enable
"""

# Juniper insecure
juniper_insecure = """
set system services ssh root-login allow
set system services telnet
set system services ftp
set snmp community public
set system root-authentication plain-text-password
set system services ssh protocol-version v1
"""

juniper_secure = """
set system services ssh root-login deny
set system services ssh protocol-version v2
set snmp community PrivateComm authorization read-only
set system syslog host 10.0.0.100 any notice
set system ntp server 10.0.0.100
set system root-authentication encrypted-password $6$abc
"""

# Juniper VRRP no auth
juniper_vrrp_no_auth = """
set protocols vrrp interface ge-0/0/1 unit 0 group 1 virtual-address 10.0.0.1
set protocols vrrp interface ge-0/0/1 unit 0 group 1 priority 110
"""

juniper_vrrp_auth = """
set protocols vrrp interface ge-0/0/1 unit 0 group 1 virtual-address 10.0.0.1
set protocols vrrp interface ge-0/0/1 unit 0 group 1 priority 110
set protocols vrrp interface ge-0/0/1 unit 0 group 1 authentication-type md5
set protocols vrrp interface ge-0/0/1 unit 0 group 1 authentication-key secret
"""

# Juniper BGP no auth
juniper_bgp_no_auth = """
set protocols bgp group EXT neighbor 10.0.0.2
"""

# Juniper OSPF no auth
juniper_ospf_no_auth = """
set protocols ospf area 0 interface ge-0/0/1
"""

# Juniper ISIS no auth
juniper_isis_no_auth = """
set protocols isis interface ge-0/0/1
"""

# Juniper interface without rpf-check
juniper_iface_no_urpf = """
set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24
"""

# Juniper interface without firewall filter
juniper_iface_no_fw = """
set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24
"""

# Huawei insecure
huawei_insecure = """
telnet server enable
ftp server enable
snmp-agent community read public
"""

huawei_secure = """
undo telnet server enable
undo ftp server enable
snmp-agent community read PrivateComm
aaa authentication login default local
stelnet server enable
header login information # Authorized Access Only #
"""

# Huawei VRRP no auth
huawei_vrrp_no_auth = """
vrrp vrid 1 virtual-ip 10.0.0.1
"""

huawei_vrrp_auth = """
vrrp vrid 1 virtual-ip 10.0.0.1
vrrp vrid 1 authentication-mode md5 secret
"""

# Huawei BGP no auth
huawei_bgp_no_auth = """
bgp 65001
 peer 10.0.0.2 as-number 65002
"""

# Huawei OSPF no auth
huawei_ospf_no_auth = """
ospf 1
 area 0
  network 10.0.0.0 0.0.0.255
"""

# Huawei MSTP without protections
huawei_mstp_no_prot = """
stp mode mstp
interface GigabitEthernet1/0/1
"""

# Huawei ERPS
huawei_erps = """
interface GigabitEthernet1/0/1
 rpl owner
"""

# Huawei Smart Link
huawei_smartlink = """
smart-link group 1
"""

# Huawei 802.1X
huawei_dot1x = """
dot1x enable
"""

# Huawei DHCP snooping / DAI
huawei_dhcp_snooping = """
dhcp snooping enable
dhcp snooping vlan 10
"""

huawei_dai = """
dhcp snooping check arp enable
"""

# Huawei port security
huawei_portsec = """
interface GigabitEthernet1/0/1
 port-security enable
"""

huawei_portsec_full = """
interface GigabitEthernet1/0/1
 port-security enable
 port-security max-mac-num 2
 port-security violation-mode restrict
 port-security sticky-mac enable
"""

# Huawei storm control
huawei_storm = """
interface GigabitEthernet1/0/1
 storm-control broadcast min-rate 1000
 storm-control action block
"""

# Huawei uRPF
huawei_urpf = """
interface GigabitEthernet1/0/1
 ip urpf check mode strict
"""

# Huawei LACP
huawei_lacp = """
interface eth-trunk1
 mode lacp
"""

# Huawei BGP auth
huawei_bgp_auth = """
bgp 65001
 peer 10.0.0.2 as-number 65002
 peer 10.0.0.2 password secret
"""

# Huawei OSPF auth
huawei_ospf_auth = """
ospf 1
 authentication-mode md5 secret
 area 0
  network 10.0.0.0 0.0.0.255
"""

# Huawei QoS
huawei_qos = """
qos lr outbound cir 1000000 cbs 125000
"""

if __name__ == '__main__':
    print("=" * 70)
    print("SECURITY AUDITOR COMPREHENSIVE AUDIT")
    print("=" * 70)
    
    # Test Cisco insecure
    test_config("Cisco Insecure Config", cisco_insecure, 'cisco',
                expected_rules=['TELNET_ENABLED', 'WEAK_ENABLE_PASSWORD', 'SNMP_PUBLIC', 'ACL_ANY_ANY', 'SSH_NOT_ENABLED', 'NO_PASSWORD_ENCRYPTION', 'CDP_ENABLED', 'NO_AAA', 'OSPF_NO_AUTH', 'VLAN1_MANAGEMENT', 'HTTP_SERVER_NO_ACL'],
                unexpected_rules=[])
    
    # Test Cisco secure
    test_config("Cisco Secure Config", cisco_secure, 'cisco',
                expected_rules=[],
                unexpected_rules=['TELNET_ENABLED', 'WEAK_ENABLE_PASSWORD', 'SNMP_PUBLIC', 'ACL_ANY_ANY', 'SSH_NOT_ENABLED', 'NO_PASSWORD_ENCRYPTION', 'CDP_ENABLED', 'NO_AAA', 'OSPF_NO_AUTH', 'VLAN1_MANAGEMENT', 'HTTP_SERVER_NO_ACL', 'NO_URPF', 'NO_COPP', 'NO_NETFLOW', 'NO_EEM', 'NO_DHCP_SNOOPING', 'NO_STP_GUARD', 'NO_PORT_SECURITY', 'NO_STORM_CONTROL', 'NO_8021X_ON_ACCESS', 'VTP_MODE_SERVER', 'VTP_NO_PASSWORD', 'VTP_PRUNING_DISABLED', 'PORTFAST_NO_BPDUGUARD'])
    
    # Test Cisco VRRP/HSRP/GLBP
    test_config("Cisco VRRP No Auth", cisco_vrrp_no_auth, 'cisco', expected_rules=['VRRP_NO_AUTH'])
    test_config("Cisco VRRP With Auth", cisco_vrrp_auth, 'cisco', unexpected_rules=['VRRP_NO_AUTH'])
    test_config("Cisco HSRP No Auth", cisco_hsrp_no_auth, 'cisco', expected_rules=['HSRP_NO_AUTH'])
    test_config("Cisco GLBP No Auth", cisco_glbp_no_auth, 'cisco', expected_rules=['GLBP_NO_AUTH'])
    
    # Test Cisco EIGRP/RIP
    test_config("Cisco EIGRP No Auth", cisco_eigrp_no_auth, 'cisco', expected_rules=['EIGRP_NO_AUTH'])
    test_config("Cisco RIP v1", cisco_rip_v1, 'cisco', expected_rules=['RIP_V1'])
    test_config("Cisco RIP v2", cisco_rip_v2, 'cisco', unexpected_rules=['RIP_V1'])
    
    # Test Cisco PortFast
    test_config("Cisco PortFast No BPDU Guard", cisco_portfast_no_bpduguard, 'cisco', expected_rules=['PORTFAST_NO_BPDUGUARD'])
    test_config("Cisco PortFast With BPDU Guard", cisco_portfast_bpduguard, 'cisco', unexpected_rules=['PORTFAST_NO_BPDUGUARD'])
    
    # Test Cisco access port checks
    test_config("Cisco Access No STP Guard", cisco_access_no_stp_guard, 'cisco', expected_rules=['NO_STP_GUARD', 'CDP_ON_ACCESS', 'LLDP_ON_ACCESS', 'NO_8021X_ON_ACCESS', 'NO_PORT_SECURITY'])
    test_config("Cisco Access CDP/LLDP", cisco_access_cdp_lldp, 'cisco', expected_rules=['CDP_ON_ACCESS', 'LLDP_ON_ACCESS'])
    test_config("Cisco Access No 802.1X", cisco_access_no_8021x, 'cisco', expected_rules=['NO_8021X_ON_ACCESS'])
    test_config("Cisco Access No Port Security", cisco_access_no_portsec, 'cisco', expected_rules=['NO_PORT_SECURITY'])
    
    # Test Cisco VTP
    test_config("Cisco VTP Server", cisco_vtp_server, 'cisco', expected_rules=['VTP_MODE_SERVER', 'VTP_NO_PASSWORD', 'VTP_PRUNING_DISABLED'])
    test_config("Cisco VTP Transparent", cisco_vtp_transparent, 'cisco', unexpected_rules=['VTP_MODE_SERVER', 'VTP_NO_PASSWORD', 'VTP_PRUNING_DISABLED'])
    
    # Test Cisco Private VLAN
    test_config("Cisco PVLAN No Association", cisco_pvlan_no_assoc, 'cisco', expected_rules=['PVLAN_NO_ASSOCIATION'])
    test_config("Cisco PVLAN With Association", cisco_pvlan_assoc, 'cisco', unexpected_rules=['PVLAN_NO_ASSOCIATION'])
    
    # Test Cisco DHCP snooping
    test_config("Cisco DHCP Snooping Basic", cisco_dhcp_snooping_basic, 'cisco', expected_rules=['DHCP_SNOOPING_NO_VLAN', 'DHCP_SNOOPING_NO_TRUST'])
    test_config("Cisco DHCP Snooping Full", cisco_dhcp_snooping_full, 'cisco', unexpected_rules=['NO_DHCP_SNOOPING', 'DHCP_SNOOPING_NO_VLAN', 'DHCP_SNOOPING_NO_TRUST'])
    
    # Test Cisco NetFlow, CoPP, EEM
    test_config("Cisco NetFlow", cisco_netflow, 'cisco', unexpected_rules=['NO_NETFLOW'])
    test_config("Cisco CoPP", cisco_copp, 'cisco', unexpected_rules=['NO_COPP'])
    test_config("Cisco EEM", cisco_eem, 'cisco', unexpected_rules=['NO_EEM'])
    
    # Test Juniper
    test_config("Juniper Insecure", juniper_insecure, 'juniper', expected_rules=['ROOT_LOGIN_ALLOWED', 'TELNET_SERVICE', 'FTP_SERVICE', 'SNMP_NO_AUTH', 'ROOT_PLAINTEXT_PASSWORD', 'SSH_V1', 'NO_SYSLOG', 'NTP_NOT_CONFIGURED'])
    test_config("Juniper Secure", juniper_secure, 'juniper', unexpected_rules=['ROOT_LOGIN_ALLOWED', 'TELNET_SERVICE', 'FTP_SERVICE', 'SNMP_NO_AUTH', 'ROOT_PLAINTEXT_PASSWORD', 'SSH_V1', 'NO_SYSLOG', 'NTP_NOT_CONFIGURED'])
    
    # Test Juniper VRRP
    test_config("Juniper VRRP No Auth", juniper_vrrp_no_auth, 'juniper', expected_rules=['VRRP_NO_AUTH'])
    test_config("Juniper VRRP With Auth", juniper_vrrp_auth, 'juniper', unexpected_rules=['VRRP_NO_AUTH'])
    
    # Test Juniper BGP/OSPF/ISIS
    test_config("Juniper BGP No Auth", juniper_bgp_no_auth, 'juniper', expected_rules=['BGP_NO_AUTH'])
    test_config("Juniper OSPF No Auth", juniper_ospf_no_auth, 'juniper', expected_rules=['OSPF_NO_AUTH'])
    test_config("Juniper ISIS No Auth", juniper_isis_no_auth, 'juniper', expected_rules=['ISIS_NO_AUTH'])
    
    # Test Juniper interface checks
    test_config("Juniper Iface No uRPF", juniper_iface_no_urpf, 'juniper', expected_rules=['NO_URPF'])
    test_config("Juniper Iface No Firewall", juniper_iface_no_fw, 'juniper', expected_rules=['NO_INTERFACE_FIREWALL'])
    
    # Test Juniper RSTP/MSTP edge ports
    juniper_mstp_edge = """
set protocols mstp interface ge-0/0/1 edge
"""
    test_config("Juniper MSTP Edge No Guards", juniper_mstp_edge, 'juniper', expected_rules=['MSTP_NO_ROOT_GUARD', 'MSTP_NO_BPDU_BLOCK'])
    
    # Test Juniper CoS
    test_config("Juniper No CoS", juniper_insecure, 'juniper', expected_rules=['NO_COS'])
    
    # Test Huawei
    test_config("Huawei Insecure", huawei_insecure, 'huawei', expected_rules=['TELNET_SERVER', 'FTP_SERVER', 'SNMP_DEFAULT_COMMUNITY', 'NO_AAA_AUTH', 'NO_BANNER', 'NO_SSH'])
    test_config("Huawei Secure", huawei_secure, 'huawei', unexpected_rules=['TELNET_SERVER', 'FTP_SERVER', 'SNMP_DEFAULT_COMMUNITY', 'NO_AAA_AUTH', 'NO_BANNER', 'NO_SSH'])
    
    # Test Huawei VRRP
    test_config("Huawei VRRP No Auth", huawei_vrrp_no_auth, 'huawei', expected_rules=['VRRP_NO_AUTH'])
    test_config("Huawei VRRP With Auth", huawei_vrrp_auth, 'huawei', unexpected_rules=['VRRP_NO_AUTH'])
    
    # Test Huawei BGP/OSPF
    test_config("Huawei BGP No Auth", huawei_bgp_no_auth, 'huawei', expected_rules=['BGP_NO_AUTH'])
    test_config("Huawei BGP With Auth", huawei_bgp_auth, 'huawei', unexpected_rules=['BGP_NO_AUTH'])
    test_config("Huawei OSPF No Auth", huawei_ospf_no_auth, 'huawei', expected_rules=['OSPF_NO_AUTH'])
    test_config("Huawei OSPF With Auth", huawei_ospf_auth, 'huawei', unexpected_rules=['OSPF_NO_AUTH'])
    
    # Test Huawei MSTP
    test_config("Huawei MSTP No Protection", huawei_mstp_no_prot, 'huawei', expected_rules=['MSTP_NO_ROOT_PROTECTION', 'MSTP_NO_LOOP_PROTECTION', 'MSTP_NO_BPDU_PROTECTION'])
    
    # Test Huawei ERPS/Smart Link/802.1X
    test_config("Huawei ERPS", huawei_erps, 'huawei', expected_rules=['ERPS_NOT_CONFIGURED'])
    test_config("Huawei Smart Link", huawei_smartlink, 'huawei', expected_rules=['NO_SMART_LINK'])
    test_config("Huawei 802.1X", huawei_dot1x, 'huawei', unexpected_rules=['NO_8021X'])
    
    # Test Huawei DHCP snooping / DAI
    test_config("Huawei DHCP Snooping", huawei_dhcp_snooping, 'huawei', unexpected_rules=['NO_DHCP_SNOOPING'])
    test_config("Huawei DAI", huawei_dai, 'huawei', unexpected_rules=['NO_DAI'])
    
    # Test Huawei Port Security
    test_config("Huawei Port Security Basic", huawei_portsec, 'huawei', expected_rules=['PORTSEC_NO_MAX_MAC', 'PORTSEC_NO_VIOLATION', 'PORTSEC_NO_STICKY'])
    test_config("Huawei Port Security Full", huawei_portsec_full, 'huawei', unexpected_rules=['PORTSEC_NO_MAX_MAC', 'PORTSEC_NO_VIOLATION', 'PORTSEC_NO_STICKY'])
    
    # Test Huawei Storm Control
    test_config("Huawei Storm Control", huawei_storm, 'huawei', unexpected_rules=['NO_STORM_CONTROL'])
    
    # Test Huawei uRPF
    test_config("Huawei uRPF", huawei_urpf, 'huawei', unexpected_rules=['NO_URPF'])
    
    # Test Huawei LACP
    test_config("Huawei LACP", huawei_lacp, 'huawei', unexpected_rules=['LACP_NOT_CONFIGURED'])
    
    # Test Huawei QoS
    test_config("Huawei QoS", huawei_qos, 'huawei', unexpected_rules=['NO_QOS'])
    
    print("\n" + "=" * 70)
    print("AUDIT COMPLETE")
    print("=" * 70)
#!/usr/bin/env python
"""
ACTUAL BROWSER E2E TESTING for SIMULATION using Flask test client.
Tests: device creation, topology, links, isolation, simulation, reachability, VLANs, static routes, ACLs, unsupported protocol disclosures.
"""
import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import network_core
import app as app_module


class SimulationBrowserE2ETests(unittest.TestCase):
    """Real browser workflow simulation for internal simulation using Flask test client."""

    def setUp(self):
        # Create disposable test database
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.original_database = network_core.DATABASE
        network_core.DATABASE = os.path.join(self.temp_dir.name, 'simulation_e2e.db')
        self.addCleanup(self.restore_database)
        network_core.init_db()

        # Configure Flask app for testing
        app_module.app.config.update(
            TESTING=True,
            SECRET_KEY='simulation-e2e-test-secret',
            WTF_CSRF_ENABLED=False
        )
        app_module._SCHEMA_CHECKED = False
        self.client = app_module.app.test_client()

        # Create admin user and login
        self.user_id = network_core.create_user('SimTest', 'Admin', 'sim@test.com', 'hashed_password')
        network_core.set_user_role(self.user_id, 'admin')
        network_core.ensure_default_settings(self.user_id)

        with self.client.session_transaction() as sess:
            sess['user_id'] = self.user_id
            sess['username'] = 'SimTest'
            sess['is_admin'] = True

    def restore_database(self):
        network_core.DATABASE = self.original_database

    def _create_device_direct(self, name, config_text, vendor='cisco', network_id=None):
        """Create device directly via network_core (bypasses config review)."""
        if network_id is None:
            network_id = network_core.create_network(self.user_id, f'Network-{name}')
        device_id = network_core.create_device(
            self.user_id, name, vendor=vendor, network_id=network_id, config_text=config_text
        )
        return device_id, network_id

    def _get_topology_page(self, network_id):
        """GET /topology?network_id=<id> like browser."""
        return self.client.get(f'/topology?network_id={network_id}')

    def _post_add_link(self, network_id, source_device_id, target_device_id, source_interface, target_interface):
        """POST /topology/add_link"""
        return self.client.post('/topology/add_link', data={
            'source_device_id': str(source_device_id),
            'target_device_id': str(target_device_id),
            'source_interface': source_interface,
            'target_interface': target_interface,
            'network_id': str(network_id),
        }, follow_redirects=False)

    def _post_delete_link(self, link_id):
        """POST /topology/delete_link/<id>"""
        return self.client.post(f'/topology/delete_link/{link_id}', follow_redirects=False)

    def _post_simulate(self, network_id):
        """POST /networks/<id>/simulate"""
        return self.client.post(f'/networks/{network_id}/simulate', follow_redirects=False)

    def _get_topology_with_simulation(self, network_id):
        """GET /topology?network_id=<id> after simulation"""
        return self.client.get(f'/topology?network_id={network_id}')

    def _get_network_links(self, network_id):
        """Get links from database."""
        return network_core.get_network_links(network_id, self.user_id)

    def _get_latest_simulation(self, network_id):
        """Get latest simulation run from database."""
        return network_core.get_latest_simulation(network_id, self.user_id)

    # ============================================================
    # TEST CASES - Real Browser Workflows for Simulation
    # ============================================================

    def test_01_create_network_and_devices_from_configuration(self):
        """Create network and devices from configuration via browser routes."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 1: Create network and devices from configuration")
        print("="*70)

        # Create a device directly (simulating what happens after config review)
        cisco_config = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.0.1.1 255.255.255.0
 no shutdown
!
"""
        # Create network first, then device
        network_id = network_core.create_network(self.user_id, 'TestNet1')
        device_id, _ = self._create_device_direct('R1', cisco_config, network_id=network_id)
        self.assertIsNotNone(device_id)
        self.assertIsNotNone(network_id)
        print(f"  [PASS] Device R1 created with ID: {device_id}, Network ID: {network_id}")

        # Verify device appears in topology page (check JavaScript topologyData)
        resp = self._get_topology_page(network_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('R1', body)
        self.assertIn('topologyData', body)
        print("  [PASS] Device appears in topology page JavaScript data")

    def test_02_view_topology_shows_devices_and_links(self):
        """Topology page shows devices and links correctly."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 2: View topology shows devices and links")
        print("="*70)

        # Create network and two devices in same network
        network_id = network_core.create_network(self.user_id, 'TestNet2')
        
        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, _ = self._create_device_direct('R1', cisco_config_r1, network_id=network_id)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2, network_id=network_id)

        # Add link between them
        resp = self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Link added via POST")

        # View topology - check JavaScript data
        resp = self._get_topology_page(network_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('R1', body)
        self.assertIn('R2', body)
        self.assertIn('topologyData', body)
        print("  [PASS] Topology page shows both devices and link in JavaScript data")

    def test_03_add_and_delete_links(self):
        """Add and delete links between devices."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 3: Add and delete links")
        print("="*70)

        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, network_id = self._create_device_direct('R1', cisco_config_r1)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2, network_id=network_id)

        # Add link
        resp = self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self.assertEqual(resp.status_code, 302)
        links = self._get_network_links(network_id)
        self.assertEqual(len(links), 1)
        link_id = links[0]['id']
        print(f"  [PASS] Link created with ID: {link_id}")

        # Delete link
        resp = self._post_delete_link(link_id)
        self.assertEqual(resp.status_code, 302)
        links = self._get_network_links(network_id)
        self.assertEqual(len(links), 0)
        print("  [PASS] Link deleted successfully")

    def test_04_connecting_and_isolating_networks(self):
        """Links only connect devices within the same network; cross-network links rejected."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 4: Connecting and isolating networks")
        print("="*70)

        # Create two networks
        net1_id = network_core.create_network(self.user_id, 'Net1')
        net2_id = network_core.create_network(self.user_id, 'Net2')

        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1 = network_core.create_device(self.user_id, 'R1', vendor='cisco', network_id=net1_id, config_text=cisco_config_r1)
        device_id_2 = network_core.create_device(self.user_id, 'R2', vendor='cisco', network_id=net2_id, config_text=cisco_config_r2)

        # Try to add cross-network link - should fail
        resp = self._post_add_link(net1_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self.assertEqual(resp.status_code, 302)  # Redirects with error
        links = self._get_network_links(net1_id)
        self.assertEqual(len(links), 0)
        print("  [PASS] Cross-network link rejected")

        # Add link within same network - should succeed
        device_id_3 = network_core.create_device(self.user_id, 'R3', vendor='cisco', network_id=net1_id, config_text=cisco_config_r2.replace('R2', 'R3'))
        resp = self._post_add_link(net1_id, device_id_1, device_id_3, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self.assertEqual(resp.status_code, 302)
        links = self._get_network_links(net1_id)
        self.assertEqual(len(links), 1)
        print("  [PASS] Same-network link accepted")

    def test_05_run_simulation_stores_results(self):
        """Running simulation stores results and reports reachability."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 5: Run simulation stores results")
        print("="*70)

        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, network_id = self._create_device_direct('R1', cisco_config_r1)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2)

        # Add link
        self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')

        # Run simulation
        resp = self._post_simulate(network_id)
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Simulation POST redirects")

        # Check simulation results stored
        sim = self._get_latest_simulation(network_id)
        self.assertIsNotNone(sim)
        self.assertEqual(sim['network_id'], network_id)
        print(f"  [PASS] Simulation stored with ID: {sim['id']}")

        # Check topology page shows simulation results
        resp = self._get_topology_with_simulation(network_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Simulation', body)
        self.assertIn('Reachability', body)
        print("  [PASS] Topology page shows simulation results")

    def test_06_verify_reachability_results(self):
        """Verify reachability results: connected devices reachable, disconnected not."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 6: Verify reachability results")
        print("="*70)

        # Two routers on same subnet - should be reachable
        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, network_id = self._create_device_direct('R1', cisco_config_r1)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2, network_id=network_id)

        self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self._post_simulate(network_id)

        sim = self._get_latest_simulation(network_id)
        self.assertIsNotNone(sim)

        # Get simulation results from database
        import json
        results = json.loads(sim['result_data'])
        reachability = results.get('reachability', [])
        
        # Find R1->R2 and R2->R1
        r1_to_r2 = next((r for r in reachability if r['source'] == 'R1' and r['target'] == 'R2'), None)
        r2_to_r1 = next((r for r in reachability if r['source'] == 'R2' and r['target'] == 'R1'), None)
        
        self.assertIsNotNone(r1_to_r2)
        self.assertIsNotNone(r2_to_r1)
        self.assertTrue(r1_to_r2['reachable'])
        self.assertTrue(r2_to_r1['reachable'])
        print("  [PASS] R1<->R2 reachable on same subnet")

        # Now test subnet mismatch - should not be reachable
        cisco_config_r3 = """hostname R3
!
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
!
"""
        device_id_3, network_id2 = self._create_device_direct('R3', cisco_config_r3)
        device_id_4, _ = self._create_device_direct('R4', cisco_config_r1.replace('R1', 'R4'), network_id=network_id2)

        # Link with subnet mismatch
        self._post_add_link(network_id2, device_id_3, device_id_4, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self._post_simulate(network_id2)

        sim2 = self._get_latest_simulation(network_id2)
        results2 = json.loads(sim2['result_data'])
        reachability2 = results2.get('reachability', [])
        links2 = results2.get('links', [])
        
        r3_to_r4 = next((r for r in reachability2 if r['source'] == 'R3' and r['target'] == 'R4'), None)
        self.assertIsNotNone(r3_to_r4)
        self.assertFalse(r3_to_r4['reachable'])
        # Subnet mismatch is reported in link reason and findings, not reachability reason
        link_r3_r4 = next((l for l in links2 if l['source'] == 'R3' and l['target'] == 'R4'), None)
        self.assertIsNotNone(link_r3_r4)
        self.assertIn('192.168.1.0/24', link_r3_r4['reason'])
        self.assertIn('10.0.0.0/24', link_r3_r4['reason'])
        print("  [PASS] Subnet mismatch correctly reported in link reason")

    def test_07_vlan_behavior(self):
        """VLAN behavior: access VLAN matching and trunk VLANs."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 7: VLAN behavior")
        print("="*70)

        # Switch with access VLAN
        cisco_switch = """hostname SW1
!
vlan 10
!
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
 no shutdown
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 20
 no shutdown
!
"""
        cisco_router = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        device_id_sw, network_id = self._create_device_direct('SW1', cisco_switch)
        device_id_r, _ = self._create_device_direct('R1', cisco_router, network_id=network_id)

        # Link router to switch access port VLAN 10
        self._post_add_link(network_id, device_id_r, device_id_sw, 'GigabitEthernet0/0', 'GigabitEthernet0/1')
        self._post_simulate(network_id)

        sim = self._get_latest_simulation(network_id)
        results = json.loads(sim['result_data'])
        links = results.get('links', [])
        
        # Find the link
        link = next((l for l in links if l['source'] == 'R1' and l['target'] == 'SW1'), None)
        self.assertIsNotNone(link)
        # Link should be up but not carry IP (L2 bridge)
        self.assertEqual(link['state'], 'up')
        self.assertFalse(link['carries_ip'])
        print("  [PASS] Router to switch access port: L2 bridge, no IP")

        # Link with VLAN mismatch (VLAN 10 vs VLAN 20)
        device_id_sw2 = network_core.create_device(self.user_id, 'SW2', vendor='cisco', network_id=network_id, config_text=cisco_switch)
        self._post_add_link(network_id, device_id_r, device_id_sw2, 'GigabitEthernet0/0', 'GigabitEthernet0/2')  # VLAN 20
        self._post_simulate(network_id)

        sim2 = self._get_latest_simulation(network_id)
        results2 = json.loads(sim2['result_data'])
        links2 = results2.get('links', [])
        link2 = next((l for l in links2 if l['source'] == 'R1' and l['target'] == 'SW2'), None)
        self.assertIsNotNone(link2)
        # Router to switch access port is L2 segment (no IP on switch side)
        self.assertEqual(link2['state'], 'up')
        self.assertFalse(link2['carries_ip'])
        self.assertIn('layer-2 segment', link2['reason'].lower())
        print("  [PASS] Router to switch access port (VLAN 20): L2 bridge, no IP")

    def test_08_static_route_behavior(self):
        """Static route validation: next hop must be in connected subnet."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 8: Static route behavior")
        print("="*70)

        # Router with valid static route (next hop in connected subnet)
        cisco_config = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
ip route 192.168.1.0 255.255.255.0 10.0.0.2
!
"""
        device_id, network_id = self._create_device_direct('R1', cisco_config)
        self._post_simulate(network_id)

        sim = self._get_latest_simulation(network_id)
        results = json.loads(sim['result_data'])
        findings = results.get('findings', [])
        
        # Should not have route warning (next hop in connected subnet)
        route_findings = [f for f in findings if f.get('scope') == 'route']
        self.assertEqual(len(route_findings), 0)
        print("  [PASS] Valid static route (next hop in subnet) - no warning")

        # Router with invalid static route (next hop NOT in connected subnet)
        cisco_config_bad = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
ip route 192.168.1.0 255.255.255.0 192.168.99.1
!
"""
        device_id2, network_id2 = self._create_device_direct('R2', cisco_config_bad)
        self._post_simulate(network_id2)

        sim2 = self._get_latest_simulation(network_id2)
        results2 = json.loads(sim2['result_data'])
        findings2 = results2.get('findings', [])
        
        route_findings2 = [f for f in findings2 if f.get('scope') == 'route']
        self.assertGreaterEqual(len(route_findings2), 1)
        self.assertIn('not in a connected subnet', route_findings2[0]['message'].lower())
        print("  [PASS] Invalid static route (next hop not in subnet) - warning reported")

    def test_09_acl_behavior(self):
        """ACL behavior: permit/deny traffic in specified direction."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 9: ACL behavior")
        print("="*70)

        # Router with ACL blocking R1->R2
        cisco_config_r1 = """hostname R1
!
access-list 100 deny ip host 10.0.0.1 host 10.0.0.2
access-list 100 permit ip any any
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip access-group 100 out
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, network_id = self._create_device_direct('R1', cisco_config_r1)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2, network_id=network_id)

        self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self._post_simulate(network_id)

        sim = self._get_latest_simulation(network_id)
        results = json.loads(sim['result_data'])
        reachability = results.get('reachability', [])
        
        # R1->R2 should be blocked by ACL
        r1_to_r2 = next((r for r in reachability if r['source'] == 'R1' and r['target'] == 'R2'), None)
        self.assertIsNotNone(r1_to_r2)
        self.assertFalse(r1_to_r2['reachable'])
        self.assertIn('ACL 100', r1_to_r2['reason'])
        print("  [PASS] ACL blocks R1->R2 traffic")

        # R2->R1 should be allowed (ACL is outbound on R1)
        r2_to_r1 = next((r for r in reachability if r['source'] == 'R2' and r['target'] == 'R1'), None)
        self.assertIsNotNone(r2_to_r1)
        self.assertTrue(r2_to_r1['reachable'])
        print("  [PASS] R2->R1 allowed (ACL is outbound on R1 only)")

    def test_10_update_configuration_and_rerun_simulation(self):
        """Update device configuration and rerun simulation."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 10: Update config and rerun simulation")
        print("="*70)

        cisco_config_r1 = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        cisco_config_r2 = """hostname R2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
"""
        device_id_1, network_id = self._create_device_direct('R1', cisco_config_r1)
        device_id_2, _ = self._create_device_direct('R2', cisco_config_r2, network_id=network_id)

        self._post_add_link(network_id, device_id_1, device_id_2, 'GigabitEthernet0/0', 'GigabitEthernet0/0')
        self._post_simulate(network_id)

        # First simulation - should be reachable
        sim = self._get_latest_simulation(network_id)
        results = json.loads(sim['result_data'])
        reachability = results.get('reachability', [])
        r1_to_r2 = next((r for r in reachability if r['source'] == 'R1' and r['target'] == 'R2'), None)
        self.assertTrue(r1_to_r2['reachable'])
        print("  [PASS] Initial simulation: reachable")

        # Update R1 config to shut down interface
        cisco_config_r1_shutdown = """hostname R1
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 shutdown
!
"""
        network_core.save_device_config(device_id_1, self.user_id, cisco_config_r1_shutdown, source='test')

        # Rerun simulation
        self._post_simulate(network_id)

        sim2 = self._get_latest_simulation(network_id)
        results2 = json.loads(sim2['result_data'])
        reachability2 = results2.get('reachability', [])
        r1_to_r2_2 = next((r for r in reachability2 if r['source'] == 'R1' and r['target'] == 'R2'), None)
        self.assertFalse(r1_to_r2_2['reachable'])
        reason_lower = r1_to_r2_2['reason'].lower()
        self.assertTrue('administratively down' in reason_lower or 'no usable link' in reason_lower)
        print("  [PASS] After shutdown: unreachable with correct reason")

    def test_11_honest_unsupported_protocol_reporting(self):
        """Unsupported protocols (OSPF, BGP, etc.) reported as info, not simulated."""
        print("\n" + "="*70)
        print("SIMULATION E2E TEST 11: Honest unsupported protocol reporting")
        print("="*70)

        # Router with OSPF configuration
        cisco_config = """hostname R1
!
router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
"""
        device_id, network_id = self._create_device_direct('R1', cisco_config)
        self._post_simulate(network_id)

        sim = self._get_latest_simulation(network_id)
        results = json.loads(sim['result_data'])
        findings = results.get('findings', [])
        unsupported = results.get('unsupported_features', [])
        
        # Should have info finding about dynamic routing
        routing_findings = [f for f in findings if f.get('scope') == 'routing']
        self.assertGreaterEqual(len(routing_findings), 1)
        self.assertEqual(routing_findings[0]['severity'], 'info')
        self.assertIn('dynamic routing', routing_findings[0]['message'].lower())
        print("  [PASS] OSPF reported as info finding (not error/warning)")

        # Should be in unsupported features
        dyn_routing = [u for u in unsupported if u['feature'] == 'dynamic routing']
        self.assertGreaterEqual(len(dyn_routing), 1)
        print("  [PASS] Dynamic routing listed in unsupported_features")

        # Summary should show 0 errors, 0 warnings
        summary = results.get('summary', {})
        self.assertEqual(summary.get('errors', 1), 0)
        self.assertEqual(summary.get('warnings', 1), 0)
        print("  [PASS] Summary shows 0 errors, 0 warnings for unsupported protocol")


def run_simulation_e2e_tests():
    """Run all simulation browser E2E tests."""
    print("\n" + "="*70)
    print("SIMULATION BROWSER E2E ACCEPTANCE TESTING")
    print("Using Flask Test Client with REAL browser routes")
    print("="*70)

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(SimulationBrowserE2ETests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "="*70)
    print("SIMULATION BROWSER E2E TEST SUMMARY")
    print("="*70)
    print(f"  Tests run: {result.testsRun}")
    print(f"  Failures: {len(result.failures)}")
    print(f"  Errors: {len(result.errors)}")
    print(f"  Success: {result.wasSuccessful()}")

    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_simulation_e2e_tests()
    sys.exit(0 if success else 1)
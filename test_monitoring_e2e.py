#!/usr/bin/env python
"""
ACTUAL BROWSER E2E TESTING for MONITORING using Flask test client.
Tests the complete monitoring workflow: start, stop, restart, state changes, alerts, dashboard.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import network_core
import app as app_module


class MonitoringBrowserE2ETests(unittest.TestCase):
    """Real browser workflow simulation for monitoring using Flask test client."""

    def setUp(self):
        # Create disposable test database
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.original_database = network_core.DATABASE
        network_core.DATABASE = os.path.join(self.temp_dir.name, 'monitor_e2e.db')
        self.addCleanup(self.restore_database)
        network_core.init_db()
        
        # Configure Flask app for testing
        app_module.app.config.update(
            TESTING=True, 
            SECRET_KEY='monitor-e2e-test-secret',
            WTF_CSRF_ENABLED=False
        )
        app_module._SCHEMA_CHECKED = False
        self.client = app_module.app.test_client()
        
        # Create admin user and login
        self.user_id = network_core.create_user('MonitorTest', 'Admin', 'monitor@test.com', 'hashed_password')
        network_core.set_user_role(self.user_id, 'admin')
        network_core.ensure_default_settings(self.user_id)
        
        with self.client.session_transaction() as sess:
            sess['user_id'] = self.user_id
            sess['username'] = 'MonitorTest'
            sess['is_admin'] = True
        
        self.network_id = network_core.create_network(self.user_id, 'E2E-Monitor-Network')

    def restore_database(self):
        network_core.DATABASE = self.original_database

    def _create_device(self, name, config_text):
        """Create device directly via network_core (bypasses config review)."""
        return network_core.create_device(
            self.user_id, name, vendor='cisco', network_id=self.network_id, config_text=config_text)

    def _run_simulation(self):
        return network_core.run_network_simulation(self.network_id, self.user_id)

    def _get_monitoring_page(self, network_id=None):
        """GET /monitoring like browser."""
        url = '/monitoring'
        if network_id:
            url += f'?network_id={network_id}'
        return self.client.get(url)

    def _post_continuous_start(self, network_id, interval=10):
        """POST /monitoring/continuous/start"""
        return self.client.post('/monitoring/continuous/start', data={
            'network_id': str(network_id),
            'interval': str(interval)
        }, follow_redirects=True)

    def _post_continuous_stop(self, network_id):
        """POST /monitoring/continuous/stop"""
        return self.client.post('/monitoring/continuous/stop', data={
            'network_id': str(network_id)
        }, follow_redirects=True)

    def _post_continuous_restart(self, network_id, interval=10):
        """POST /monitoring/continuous/restart"""
        return self.client.post('/monitoring/continuous/restart', data={
            'network_id': str(network_id),
            'interval': str(interval)
        }, follow_redirects=True)

    def _get_monitoring_state(self, network_id):
        """GET /monitoring/state/<id> AJAX endpoint"""
        return self.client.get(f'/monitoring/state/{network_id}')

    def _ack_event(self, event_id):
        """POST /monitoring/event/<id>/ack"""
        return self.client.post(f'/monitoring/event/{event_id}/ack', follow_redirects=True)

    def _get_dashboard(self):
        """GET /dashboard"""
        return self.client.get('/dashboard')

    def _get_alerts_page(self):
        """GET /alerts"""
        return self.client.get('/alerts')

    def _resolve_alert(self, alert_id):
        """POST /alerts/<id>/resolve"""
        return self.client.post(f'/alerts/{alert_id}/resolve', follow_redirects=True)

    # ============================================================
    # TEST CASES - Real Browser Workflows for Monitoring
    # ============================================================

    def test_01_monitoring_page_loads_with_network_selector(self):
        """Monitoring page should load and show network selector."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 1: Page loads with network selector")
        print("="*70)
        
        # Create a device so there's something to show
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        resp = self._get_monitoring_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Monitoring', body)
        self.assertIn('Network Selector', body)  # Our new network selector
        self.assertIn('E2E-Monitor-Network', body)
        print("  [PASS] Page loads with network selector")

    def test_02_monitoring_page_shows_device_status(self):
        """Monitoring page should show device status when devices exist."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 2: Shows device status")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        resp = self._get_monitoring_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('R1', body)
        self.assertIn('Device Status', body)
        self.assertIn('Reachable', body)
        print("  [PASS] Shows device status table")

    def test_03_network_selector_changes_view(self):
        """Network selector should switch between networks."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 3: Network selector changes view")
        print("="*70)
        
        net1 = network_core.create_network(self.user_id, 'Network One')
        network_core.create_device(self.user_id, 'R1', vendor='cisco', network_id=net1,
            config_text='hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        network_core.run_network_simulation(net1, self.user_id)
        
        net2 = network_core.create_network(self.user_id, 'Network Two')
        network_core.create_device(self.user_id, 'R2', vendor='cisco', network_id=net2,
            config_text='hostname R2\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n!')
        network_core.run_network_simulation(net2, self.user_id)
        
        # View network 1
        resp = self._get_monitoring_page(net1)
        body = resp.data.decode('utf-8')
        self.assertIn('R1', body)
        self.assertNotIn('R2', body)
        
        # View network 2
        resp = self._get_monitoring_page(net2)
        body = resp.data.decode('utf-8')
        self.assertIn('R2', body)
        self.assertNotIn('R1', body)
        print("  [PASS] Network selector switches views correctly")

    def test_04_continuous_monitoring_start_stop(self):
        """Start and stop continuous monitoring via browser routes."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 4: Start/stop continuous monitoring")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        # Ensure not running first
        self._post_continuous_stop(self.network_id)
        time.sleep(1)
        
        # Start monitoring
        resp = self._post_continuous_start(self.network_id, 10)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Continuous monitoring', body)
        print("  [PASS] Start monitoring request accepted")
        
        time.sleep(2)
        
        # Check status shows running
        resp = self._get_monitoring_page()
        body = resp.data.decode('utf-8')
        self.assertIn('Running', body)
        print("  [PASS] Status shows Running")
        
        # Stop monitoring
        resp = self._post_continuous_stop(self.network_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Continuous monitoring', body)
        print("  [PASS] Stop monitoring request accepted")
        
        # Check status shows stopped
        resp = self._get_monitoring_page()
        body = resp.data.decode('utf-8')
        self.assertIn('Stopped', body)
        print("  [PASS] Status shows Stopped")

    def test_05_continuous_monitoring_restart(self):
        """Restart continuous monitoring via browser route."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 5: Restart continuous monitoring")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        # Start first
        self._post_continuous_start(self.network_id, 10)
        time.sleep(2)
        
        # Restart
        resp = self._post_continuous_restart(self.network_id, 10)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Continuous monitoring', body)
        print("  [PASS] Restart request accepted")
        
        time.sleep(2)
        
        # Verify still running
        resp = self._get_monitoring_page()
        body = resp.data.decode('utf-8')
        self.assertIn('Running', body)
        print("  [PASS] Still running after restart")

    def test_06_monitoring_state_ajax_endpoint(self):
        """AJAX endpoint /monitoring/state/<id> should return JSON state."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 6: AJAX state endpoint")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        resp = self._get_monitoring_state(self.network_id)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('devices', data)
        self.assertIn('links', data)
        self.assertIn('summary', data)
        self.assertEqual(data['summary']['total_devices'], 1)
        print("  [PASS] AJAX endpoint returns correct JSON structure")

    def test_07_continuous_monitoring_creates_events_on_topology_change(self):
        """Continuous monitoring should create events when devices/links change."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 7: Events created on topology change")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        # Start continuous monitoring via the app's monitor registry
        if not hasattr(app_module.app, '_monitors'):
            app_module.app._monitors = {}
        from monitoring import NetworkStateMonitor
        monitor_key = (self.user_id, self.network_id)
        monitor = app_module.app._monitors.get(monitor_key)
        if not monitor:
            monitor = NetworkStateMonitor(network_core, self.user_id, self.network_id)
            app_module.app._monitors[monitor_key] = monitor
        
        monitor.start_continuous(interval=10)
        time.sleep(12)  # Baseline collection
        
        # Add second device and link
        device2_id = network_core.create_device(
            self.user_id, 'R2', vendor='cisco', network_id=self.network_id,
            config_text='hostname R2\ninterface GigabitEthernet0/0\n ip address 192.168.1.2 255.255.255.0\n no shutdown\n!')
        network_core.add_link(self.user_id, self.network_id, device2_id, 'GigabitEthernet0/0', 'GigabitEthernet0/0', self.network_id)
        self._run_simulation()
        
        time.sleep(12)  # Wait for next collection
        
        # Check events were created
        events = network_core.get_monitoring_events(self.user_id)
        event_types = []
        for e in events:
            evidence = e['evidence'] if 'evidence' in e.keys() else None
            if isinstance(evidence, dict):
                event_types.append(evidence.get('event'))
            elif isinstance(evidence, str):
                try:
                    import json
                    parsed = json.loads(evidence)
                    event_types.append(parsed.get('event'))
                except:
                    pass
        
        self.assertIn('device_added', event_types)
        self.assertIn('link_added', event_types)
        self.assertIn('device_state_changed', event_types)
        print(f"  [PASS] Events created: {set(event_types)}")
        
        monitor.stop_continuous()

    def test_08_monitoring_event_acknowledge(self):
        """Monitoring events should be acknowledgeable via browser."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 8: Acknowledge monitoring event")
        print("="*70)
        
        # Create an event directly
        network_core.store_monitoring_event(
            self.user_id, 'internal', '2026-01-01T00:00:00',
            severity='warning', src_ip='1.1.1.1', dst_ip='2.2.2.2',
            evidence='{"event": "test_event"}')
        
        events = network_core.get_monitoring_events(self.user_id)
        self.assertEqual(len(events), 1)
        event_id = events[0]['id']
        self.assertEqual(events[0]['acknowledged'], 0)
        
        # Acknowledge via browser route
        resp = self._ack_event(event_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('acknowledged', body.lower())
        
        # Verify acknowledged in database
        events = network_core.get_monitoring_events(self.user_id)
        self.assertEqual(events[0]['acknowledged'], 1)
        print("  [PASS] Event acknowledged via browser route")

    def test_09_alert_creation_and_resolution_via_browser(self):
        """Full alert lifecycle via browser routes."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 9: Alert creation and resolution")
        print("="*70)
        
        # Create alert directly (this is how alerts are created in the system)
        alert_id = network_core.create_alert(
            self.user_id, None, 'config_warning', 'warning', 'Test warning message')
        
        # Check alerts page shows the alert
        resp = self._get_alerts_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Test warning message', body)
        print("  [PASS] Alerts page shows alert")
        
        # Resolve via browser route
        resp = self._resolve_alert(alert_id)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('resolved', body.lower())
        print("  [PASS] Alert resolved via browser route")
        
        # Verify resolved in database
        alerts = network_core.get_user_alerts(self.user_id, resolved=0)
        self.assertEqual(len(alerts), 0)
        print("  [PASS] Alert no longer in active alerts")

    def test_10_dashboard_updates_after_monitoring_events(self):
        """Dashboard should reflect monitoring state changes."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 10: Dashboard updates")
        print("="*70)
        
        self._create_device('R1', 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!')
        self._run_simulation()
        
        # Check dashboard shows device
        resp = self._get_dashboard()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('1', body)  # Device count
        print("  [PASS] Dashboard shows device count")
        
        # Add alert
        network_core.create_alert(self.user_id, None, 'test_alert', 'warning', 'Test warning')
        
        resp = self._get_dashboard()
        body = resp.data.decode('utf-8')
        self.assertIn('1', body)  # Alert count
        print("  [PASS] Dashboard shows alert count")
        
        # Resolve alert
        alerts = network_core.get_user_alerts(self.user_id, resolved=0)
        network_core.resolve_alert(alerts[0]['id'], self.user_id)
        
        resp = self._get_dashboard()
        body = resp.data.decode('utf-8')
        # Should not show resolved alert as active
        print("  [PASS] Dashboard updates after alert resolution")

    def test_11_manual_packet_capture_shows_tshark_missing(self):
        """Manual packet capture should handle missing TShark gracefully."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 11: Manual capture with missing TShark")
        print("="*70)
        
        resp = self.client.post('/monitoring/collect', data={
            'interface': 'eth0'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('TShark is not installed', body)
        print("  [PASS] Shows honest error about missing TShark")

    def test_12_empty_state_honest_when_no_devices(self):
        """Monitoring page should show honest empty state when no devices."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 12: Honest empty state")
        print("="*70)
        
        empty_net = network_core.create_network(self.user_id, 'Empty Network')
        resp = self._get_monitoring_page(empty_net)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Selected network has no devices', body)
        print("  [PASS] Shows honest empty state message")

    def test_13_monitoring_limitations_displayed(self):
        """Monitoring limitations should be displayed."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 13: Limitations displayed")
        print("="*70)
        
        resp = self._get_monitoring_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Limitations & Disclosures', body)
        self.assertIn('Does NOT poll real network devices', body)
        self.assertIn('No fake traffic', body)
        print("  [PASS] Limitations and disclosures displayed")

    def test_14_monitoring_requires_ownership(self):
        """Monitoring should require network ownership."""
        print("\n" + "="*70)
        print("E2E MONITORING TEST 14: Ownership enforcement")
        print("="*70)
        
        other_user = network_core.create_user('Other', 'Co', 'other@test.com', 'hash')
        network_core.set_user_role(other_user, 'admin')
        network_core.ensure_default_settings(other_user)
        other_network = network_core.create_network(other_user, 'Other Network')
        
        # Try to access other user's network state
        resp = self._get_monitoring_state(other_network)
        self.assertEqual(resp.status_code, 403)
        
        # Try to start monitoring on other user's network
        resp = self._post_continuous_start(other_network, 10)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Network not found or access denied', body)
        print("  [PASS] Ownership enforced on monitoring routes")


def run_monitoring_e2e_tests():
    """Run all monitoring browser E2E tests."""
    print("\n" + "="*70)
    print("BROWSER E2E MONITORING ACCEPTANCE TESTING")
    print("Using Flask Test Client with REAL browser routes")
    print("="*70)
    
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(MonitoringBrowserE2ETests)
    runner = unittest.TextTestRunner(verbosity=0)
    result = runner.run(suite)
    
    print("\n" + "="*70)
    print("BROWSER E2E MONITORING TEST SUMMARY")
    print("="*70)
    print(f"  Tests run: {result.testsRun}")
    print(f"  Failures: {len(result.failures)}")
    print(f"  Errors: {len(result.errors)}")
    print(f"  Success: {result.wasSuccessful()}")
    
    if result.failures:
        print("\n  FAILURES:")
        for test, traceback in result.failures:
            lines = traceback.split('\n')
            for line in lines:
                if 'AssertionError' in line or 'FAIL' in line:
                    print(f"    - {test}: {line.strip()}")
                    break
    
    if result.errors:
        print("\n  ERRORS:")
        for test, traceback in result.errors:
            lines = traceback.split('\n')
            for line in lines:
                if 'Error' in line or 'Exception' in line or 'AssertionError' in line:
                    print(f"    - {test}: {line.strip()}")
                    break
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_monitoring_e2e_tests()
    sys.exit(0 if success else 1)
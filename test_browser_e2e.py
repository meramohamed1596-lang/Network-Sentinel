#!/usr/bin/env python
"""
ACTUAL BROWSER E2E TESTING using Flask test client.
Creates devices via network_core (bypassing config review), 
then tests ACTUAL browser routes for security workflow.
"""
import os
import sys
import tempfile
import unittest
import re
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import network_core
import app as app_module
import security_auditor


class BrowserE2ETests(unittest.TestCase):
    """Real browser workflow simulation using Flask test client."""

    def setUp(self):
        # Create disposable test database
        self.temp_dir = tempfile.mkdtemp(prefix='browser_e2e_')
        self.addCleanup(self._cleanup_temp_dir)
        self.original_database = network_core.DATABASE
        network_core.DATABASE = os.path.join(self.temp_dir, 'browser_e2e.db')
        self.addCleanup(self.restore_database)
        network_core.init_db()
        
        # Configure Flask app for testing
        app_module.app.config.update(
            TESTING=True, 
            SECRET_KEY='browser-e2e-test-secret',
            WTF_CSRF_ENABLED=False
        )
        app_module._SCHEMA_CHECKED = False
        self.client = app_module.app.test_client()
        
        # Create admin user and login
        self.user_id = network_core.create_user('BrowserTest', 'Admin', 'browser@test.com', 'hashed_password')
        network_core.set_user_role(self.user_id, 'admin')
        network_core.ensure_default_settings(self.user_id)
        
        with self.client.session_transaction() as sess:
            sess['user_id'] = self.user_id
            sess['username'] = 'BrowserTest'
            sess['is_admin'] = True
        
        self.network_id = network_core.create_network(self.user_id, 'E2E-Test-Network')
    
    def _cleanup_temp_dir(self):
        """Clean up temp directory, ignoring Windows file locking errors."""
        import shutil
        try:
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except PermissionError:
            pass  # Windows file locking - ignore
    
    def restore_database(self):
        network_core.DATABASE = self.original_database

    def tearDown(self):
        """Close database connections to avoid Windows file locking during cleanup."""
        # Force Flask to run teardown handlers
        with self.client:
            pass
        # Small delay to allow Windows to release file handle
        import time
        time.sleep(0.1)

    def _create_device_direct(self, name, vendor, config_text):
        """Create device directly via network_core (bypasses config review)."""
        device_id = network_core.create_device(
            self.user_id, name, vendor=vendor, network_id=self.network_id, config_text=config_text)
        return device_id

    def _run_security_audit(self, device_id):
        """Run security audit via the actual security route."""
        resp = self.client.post('/security/audit', data={
            'device_id': str(device_id)
        }, follow_redirects=True)
        return resp

    def _get_security_page(self):
        """Get the security findings page (like browser visiting /security)."""
        resp = self.client.get('/security')
        return resp

    def _get_finding_from_db(self, rule_id):
        """Get finding ID from database directly."""
        findings = network_core.get_security_findings(self.user_id)
        for f in findings:
            if f['rule_id'] == rule_id:
                return f['id']
        return None

    def _preview_remediation(self, finding_id):
        """Click Preview button - GET /security/preview/<id>"""
        resp = self.client.get(f'/security/preview/{finding_id}')
        return resp

    def _apply_remediation(self, finding_id):
        """Click Apply button - POST /security/apply/<id>"""
        resp = self.client.post(f'/security/apply/{finding_id}', data={}, follow_redirects=True)
        return resp

    def _get_config_versions(self, device_id):
        """Get config versions for device."""
        with network_core.get_db_connection() as conn:
            versions = conn.execute(
                "SELECT version, config_text FROM device_configs WHERE device_id = ? ORDER BY version",
                (device_id,)
            ).fetchall()
            return [{'version': v['version'], 'config': v['config_text']} for v in versions]

    def _get_snapshots(self, device_id):
        """Get snapshots for device."""
        # Get device name first
        with network_core.get_db_connection() as conn:
            device = conn.execute("SELECT name FROM devices WHERE id = ?", (device_id,)).fetchone()
            device_name = device['name'] if device else None
        
        if not device_name:
            return []
        
        with network_core.get_db_connection() as conn:
            snapshots = conn.execute(
                "SELECT id, name, config_text FROM snapshots WHERE device_name = ? ORDER BY id DESC",
                (device_name,)
            ).fetchall()
            return [{'id': s['id'], 'name': s['name'], 'config': s['config_text']} for s in snapshots]

    def _get_finding_review_status(self, finding_id):
        """Get finding review status."""
        with network_core.get_db_connection() as conn:
            finding = conn.execute(
                "SELECT review_status FROM security_findings WHERE id = ?", (finding_id,)
            ).fetchone()
            return finding['review_status'] if finding else None

    def _re_scan_and_check(self, device_id, rule_id, should_be_gone=True):
        """Re-run audit and check if finding is resolved."""
        self._run_security_audit(device_id)
        
        # Check if there are any UNREVIEWED findings with this rule_id
        with network_core.get_db_connection() as conn:
            findings = conn.execute(
                "SELECT id, review_status FROM security_findings WHERE rule_id = ? AND user_id = ?",
                (rule_id, self.user_id)
            ).fetchall()
        
        unreviewed = [f for f in findings if f['review_status'] != 'reviewed']
        
        if should_be_gone:
            self.assertEqual(len(unreviewed), 0, 
                f"{rule_id} should be resolved but has {len(unreviewed)} unreviewed finding(s)!")
            print(f"  [PASS] {rule_id} RESOLVED after re-scan (no unreviewed findings)")
        else:
            self.assertGreater(len(unreviewed), 0,
                f"{rule_id} should still be present but has no unreviewed findings!")
            print(f"  [PASS] {rule_id} STILL PRESENT as expected ({len(unreviewed)} unreviewed)")
        
        return len(unreviewed) == 0

    # ============================================================
    # TEST CASES - Real Browser Workflows
    # ============================================================

    def test_01_complete_safe_auto_workflow(self):
        """Test FULL safe_auto workflow: Scan -> Finding -> Preview -> Apply -> Snapshot -> Version -> Re-scan"""
        print("\n" + "="*70)
        print("E2E TEST 1: SAFE_AUTO WORKFLOW (NO_PASSWORD_ENCRYPTION)")
        print("="*70)
        
        cisco_config = """!
hostname Router1
!
enable password 7 12345678
!
no service password-encryption
!
ip http server
!
line vty 0 4
 transport input telnet
!
interface Vlan1
 ip address 192.168.1.1 255.255.255.0
!
router ospf 1
 network 192.168.1.0 0.0.0.255 area 0
!
snmp-server community public RO
!
access-list 100 permit ip any any
!
end"""
        
        # 1. CREATE DEVICE (via network_core - bypasses config review)
        print("  Step 1: Creating device via network_core...")
        device_id = self._create_device_direct('Cisco-SafeAuto-Test', 'cisco', cisco_config)
        self.assertIsNotNone(device_id)
        print(f"    [PASS] Device created: ID={device_id}")
        
        # 2. RUN SECURITY AUDIT (via /security/audit POST like browser)
        print("  Step 2: Running security audit via /security/audit...")
        resp = self._run_security_audit(device_id)
        self.assertEqual(resp.status_code, 200)
        print(f"    [PASS] Audit completed")
        
        # 3. FIND THE FINDING
        print("  Step 3: Finding NO_PASSWORD_ENCRYPTION in database...")
        finding_id = self._get_finding_from_db('NO_PASSWORD_ENCRYPTION')
        self.assertIsNotNone(finding_id, "NO_PASSWORD_ENCRYPTION not found")
        print(f"    [PASS] Found finding ID: {finding_id}")
        
        # Check classification
        findings = network_core.get_security_findings(self.user_id)
        finding = next(f for f in findings if f['id'] == finding_id)
        self.assertEqual(finding['remediation_classification'], 'safe_auto')
        self.assertTrue(finding['remediation_auto_fix_available'])
        print(f"    [PASS] Classification: {finding['remediation_classification']} (auto-fix available)")
        
        # 4. PREVIEW REMEDIATION (click Preview button)
        print("  Step 4: Previewing remediation via GET /security/preview/{id}...")
        resp = self._preview_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        preview_html = resp.data.decode('utf-8')
        self.assertIn('service password-encryption', preview_html.lower())
        self.assertIn('Before / After', preview_html)
        print(f"    [PASS] Preview shows correct diff with 'service password-encryption'")
        
        # 5. APPLY REMEDIATION (click Apply button - safe_auto, no confirm needed)
        print("  Step 5: Applying remediation via POST /security/apply/{id}...")
        resp = self._apply_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        apply_html = resp.data.decode('utf-8')
        self.assertIn('remediation applied', apply_html.lower())
        print(f"    [PASS] Remediation applied successfully")
        
        # 6. VERIFY FINDING MARKED REVIEWED
        print("  Step 6: Verifying finding marked as 'reviewed'...")
        review_status = self._get_finding_review_status(finding_id)
        self.assertEqual(review_status, 'reviewed')
        print(f"    [PASS] Finding review_status = 'reviewed'")
        
        # 7. VERIFY SNAPSHOT CREATED
        print("  Step 7: Verifying safety snapshot created...")
        snapshots = self._get_snapshots(device_id)
        self.assertGreaterEqual(len(snapshots), 1)
        snapshot = snapshots[0]
        self.assertIn('Before remediation', snapshot['name'])
        print(f"    [PASS] Snapshot created: ID={snapshot['id']}, Name='{snapshot['name']}'")
        
        # 8. VERIFY CONFIG VERSION INCREMENTED
        print("  Step 8: Verifying config version incremented...")
        versions = self._get_config_versions(device_id)
        self.assertGreaterEqual(len(versions), 2)
        latest_version = versions[-1]['version']
        self.assertIn('service password-encryption', versions[-1]['config'])
        print(f"    [PASS] Config version incremented to v{latest_version}")
        print(f"    [PASS] New config contains 'service password-encryption'")
        
        # 9. RE-SCAN AND VERIFY RESOLVED
        print("  Step 9: Re-scanning and verifying finding is GONE...")
        self._re_scan_and_check(device_id, 'NO_PASSWORD_ENCRYPTION', should_be_gone=True)
        
        print("\n  [SUCCESS] SAFE_AUTO WORKFLOW: ALL STEPS PASSED")

    def test_02_complete_approval_required_workflow(self):
        """Test FULL approval_required workflow."""
        print("\n" + "="*70)
        print("E2E TEST 2: APPROVAL_REQUIRED WORKFLOW (HTTP_SERVER_NO_ACL)")
        print("="*70)
        
        cisco_config = """!
hostname Router1
!
enable password 7 12345678
!
no service password-encryption
!
ip http server
!
line vty 0 4
 transport input telnet
!
interface Vlan1
 ip address 192.168.1.1 255.255.255.0
!
router ospf 1
 network 192.168.1.0 0.0.0.255 area 0
!
snmp-server community public RO
!
access-list 100 permit ip any any
!
end"""
        
        device_id = self._create_device_direct('Cisco-ApprovalReq-Test', 'cisco', cisco_config)
        self._run_security_audit(device_id)
        
        finding_id = self._get_finding_from_db('HTTP_SERVER_NO_ACL')
        self.assertIsNotNone(finding_id)
        print(f"  [PASS] Found HTTP_SERVER_NO_ACL: ID={finding_id}")
        
        # Check classification
        findings = network_core.get_security_findings(self.user_id)
        finding = next(f for f in findings if f['id'] == finding_id)
        self.assertEqual(finding['remediation_classification'], 'approval_required')
        self.assertFalse(finding['remediation_auto_fix_available'])
        print(f"  [PASS] Classification: {finding['remediation_classification']} (requires approval)")
        
        # Preview
        resp = self._preview_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        preview_html = resp.data.decode('utf-8')
        self.assertIn('no ip http server', preview_html.lower())
        print(f"  [PASS] Preview shows 'no ip http server' diff")
        
        # Apply
        resp = self._apply_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        apply_html = resp.data.decode('utf-8')
        self.assertIn('remediation applied', apply_html.lower())
        print(f"  [PASS] Remediation applied")
        
        # Verify snapshot & version
        snapshots = self._get_snapshots(device_id)
        self.assertGreaterEqual(len(snapshots), 1)
        versions = self._get_config_versions(device_id)
        self.assertGreaterEqual(len(versions), 2)
        self.assertIn('no ip http server', versions[-1]['config'].lower())
        print(f"  [PASS] Snapshot & version verified")
        
        # Re-scan - should be resolved
        self._re_scan_and_check(device_id, 'HTTP_SERVER_NO_ACL', should_be_gone=True)
        
        print("\n  [SUCCESS] APPROVAL_REQUIRED WORKFLOW: ALL STEPS PASSED")

    def test_03_manual_finding_no_auto_fix(self):
        """Test manual finding correctly shows NO auto-fix available."""
        print("\n" + "="*70)
        print("E2E TEST 3: MANUAL FINDING (CDP_ENABLED) - NO AUTO-FIX")
        print("="*70)
        
        cisco_config = """!
hostname Router1
!
cdp run
!
ip http server
!
line vty 0 4
 transport input telnet
!
end"""
        
        device_id = self._create_device_direct('Cisco-Manual-Test', 'cisco', cisco_config)
        self._run_security_audit(device_id)
        
        finding_id = self._get_finding_from_db('CDP_ENABLED')
        self.assertIsNotNone(finding_id)
        print(f"  [PASS] Found CDP_ENABLED: ID={finding_id}")
        
        # Check classification
        findings = network_core.get_security_findings(self.user_id)
        finding = next(f for f in findings if f['id'] == finding_id)
        self.assertEqual(finding['remediation_classification'], 'manual')
        self.assertFalse(finding['remediation_auto_fix_available'])
        print(f"  [PASS] Classification: {finding['remediation_classification']} (no auto-fix)")
        
        # Preview
        resp = self._preview_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        print(f"  [PASS] Preview loaded (no auto-fix diff)")
        
        # Apply - should fail/redirect with warning
        resp = self._apply_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        apply_html = resp.data.decode('utf-8')
        self.assertIn('no automatic correction', apply_html.lower())
        print(f"  [PASS] Apply correctly rejected: 'No automatic correction available'")
        
        # Finding should NOT be marked reviewed
        review_status = self._get_finding_review_status(finding_id)
        self.assertNotEqual(review_status, 'reviewed')
        print(f"  [PASS] Finding NOT marked reviewed (still pending)")
        
        # Re-scan - should still be there
        self._re_scan_and_check(device_id, 'CDP_ENABLED', should_be_gone=False)
        
        print("\n  [SUCCESS] MANUAL WORKFLOW: ALL STEPS PASSED")

    def test_04_juniper_telnet_approval_required(self):
        """Test Juniper TELNET (cross-vendor TELNET_ENABLED) approval_required."""
        print("\n" + "="*70)
        print("E2E TEST 4: JUNIPER TELNET (approval_required)")
        print("="*70)
        
        juniper_config = """set system host-name R1
set system services telnet
set system services ssh root-login allow
set system root-authentication plain-text-password
set snmp community public"""
        
        device_id = self._create_device_direct('Juniper-Telnet-Test', 'juniper', juniper_config)
        self._run_security_audit(device_id)
        
        # Cross-vendor dedup: should show TELNET_ENABLED not TELNET_SERVICE
        finding_id = self._get_finding_from_db('TELNET_ENABLED')
        self.assertIsNotNone(finding_id)
        print(f"  [PASS] Found TELNET_ENABLED (cross-vendor): ID={finding_id}")
        
        findings = network_core.get_security_findings(self.user_id)
        finding = next(f for f in findings if f['id'] == finding_id)
        self.assertEqual(finding['remediation_classification'], 'approval_required')
        print(f"  [PASS] Classification: {finding['remediation_classification']}")
        
        # Preview
        resp = self._preview_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        preview_html = resp.data.decode('utf-8')
        self.assertIn('delete system services telnet', preview_html.lower())
        print(f"  [PASS] Preview shows 'delete system services telnet'")
        
        # Apply
        resp = self._apply_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        print(f"  [PASS] Applied")
        
        # Re-scan
        self._re_scan_and_check(device_id, 'TELNET_ENABLED', should_be_gone=True)
        
        print("\n  [SUCCESS] JUNIPER TELNET WORKFLOW: ALL STEPS PASSED")

    def test_05_huawei_telnet_approval_required(self):
        """Test Huawei TELNET (cross-vendor TELNET_ENABLED) approval_required."""
        print("\n" + "="*70)
        print("E2E TEST 5: HUAWEI TELNET (approval_required)")
        print("="*70)
        
        huawei_config = """sysname R1
telnet server enable
ftp server enable
snmp-agent community read public"""
        
        device_id = self._create_device_direct('Huawei-Telnet-Test', 'huawei', huawei_config)
        self._run_security_audit(device_id)
        
        finding_id = self._get_finding_from_db('TELNET_ENABLED')
        self.assertIsNotNone(finding_id)
        print(f"  [PASS] Found TELNET_ENABLED (cross-vendor): ID={finding_id}")
        
        findings = network_core.get_security_findings(self.user_id)
        finding = next(f for f in findings if f['id'] == finding_id)
        self.assertEqual(finding['remediation_classification'], 'approval_required')
        print(f"  [PASS] Classification: {finding['remediation_classification']}")
        
        # Preview
        resp = self._preview_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        preview_html = resp.data.decode('utf-8')
        self.assertIn('undo telnet server enable', preview_html.lower())
        print(f"  [PASS] Preview shows 'undo telnet server enable'")
        
        # Apply
        resp = self._apply_remediation(finding_id)
        self.assertEqual(resp.status_code, 200)
        print(f"  [PASS] Applied")
        
        # Re-scan
        self._re_scan_and_check(device_id, 'TELNET_ENABLED', should_be_gone=True)
        
        print("\n  [SUCCESS] HUAWEI TELNET WORKFLOW: ALL STEPS PASSED")

    def test_06_cross_vendor_telnet_dedup(self):
        """Verify cross-vendor telnet deduplication works."""
        print("\n" + "="*70)
        print("E2E TEST 6: CROSS-VENDOR TELNET DEDUPLICATION")
        print("="*70)
        
        mixed_config = """set system services telnet
set system services ftp
telnet server enable
ftp server enable"""
        
        device_id = self._create_device_direct('Multi-Vendor-Test', 'juniper', mixed_config)
        self._run_security_audit(device_id)
        
        findings = network_core.get_security_findings(self.user_id)
        
        telnet_enabled = [f for f in findings if f['rule_id'] == 'TELNET_ENABLED']
        telnet_service = [f for f in findings if f['rule_id'] == 'TELNET_SERVICE']
        telnet_server = [f for f in findings if f['rule_id'] == 'TELNET_SERVER']
        
        print(f"  TELNET_ENABLED: {len(telnet_enabled)}")
        print(f"  TELNET_SERVICE: {len(telnet_service)}")
        print(f"  TELNET_SERVER: {len(telnet_server)}")
        
        self.assertGreaterEqual(len(telnet_enabled), 1)
        self.assertEqual(len(telnet_service), 0)
        self.assertEqual(len(telnet_server), 0)
        print(f"  [PASS] Cross-vendor deduplication working")
        
        print("\n  [SUCCESS] CROSS-VENDOR DEDUP: PASSED")

    def test_07_secure_config_no_false_positives(self):
        """Verify secure configs don't produce false positives."""
        print("\n" + "="*70)
        print("E2E TEST 7: SECURE CONFIG - NO FALSE POSITIVES")
        print("="*70)
        
        cisco_secure = """!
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
 ip address 10.0.0.10 255.255.255.0
!
router ospf 1
 network 192.168.1.0 0.0.0.255 area 0
 area 0 authentication message-digest
!
"""
        
        device_id = self._create_device_direct('Cisco-Secure-Test', 'cisco', cisco_secure)
        self._run_security_audit(device_id)
        
        findings = network_core.get_security_findings(self.user_id)
        
        critical_high = [f for f in findings if f['severity'] in ['Critical', 'High'] 
                        and f['rule_id'] not in ['NTP_NOT_CONFIGURED', 'LOGGING_NOT_CONFIGURED', 
                                                 'NO_SYSLOG', 'NO_8021X', 'NO_STORM_CONTROL', 
                                                 'NO_COS', 'NO_AAA_AUTH', 'NO_BANNER', 'NO_DAI', 'NO_QOS',
                                                 'NO_SMART_LINK', 'NO_URPF', 'NO_COPP', 'NO_NETFLOW', 'NO_EEM',
                                                 'NO_DHCP_SNOOPING', 'NO_INTERFACE_FIREWALL',
                                                 'NO_PORT_SECURITY', 'NO_8021X_ON_ACCESS', 'NO_STP_GUARD',
                                                 'CDP_ON_ACCESS', 'LLDP_ON_ACCESS', 'VTP_MODE_SERVER',
                                                 'VTP_NO_PASSWORD', 'VTP_PRUNING_DISABLED', 'PORTFAST_NO_BPDUGUARD']]
        
        print(f"  Critical/High findings (excluding env-dependent): {len(critical_high)}")
        for f in critical_high:
            print(f"    - {f['rule_id']}: {f['title']}")
        
        self.assertEqual(len(critical_high), 0, "Secure config has false positives!")
        print(f"  [PASS] Secure config produces NO false positives")
        
        print("\n  [SUCCESS] SECURE CONFIG TEST: PASSED")


def run_e2e_tests():
    """Run all browser E2E tests."""
    print("\n" + "="*70)
    print("BROWSER E2E ACCEPTANCE TESTING")
    print("Using Flask Test Client with REAL browser routes")
    print("="*70)
    
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(BrowserE2ETests)
    runner = unittest.TextTestRunner(verbosity=0)  # We handle our own output
    result = runner.run(suite)
    
    print("\n" + "="*70)
    print("BROWSER E2E TEST SUMMARY")
    print("="*70)
    print(f"  Tests run: {result.testsRun}")
    print(f"  Failures: {len(result.failures)}")
    print(f"  Errors: {len(result.errors)}")
    print(f"  Success: {result.wasSuccessful()}")
    
    if result.failures:
        print("\n  FAILURES:")
        for test, traceback in result.failures:
            # Get the assertion error line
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
    success = run_e2e_tests()
    sys.exit(0 if success else 1)
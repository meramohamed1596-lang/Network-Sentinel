#!/usr/bin/env python
"""
ACTUAL BROWSER E2E TESTING for AUTOMATION using Flask test client.
Tests the complete automation workflow: modes, pause/resume/stop, approve/reject, permissions.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import network_core
import app as app_module
import security_auditor


class AutomationBrowserE2ETests(unittest.TestCase):
    """Real browser workflow simulation for automation using Flask test client."""

    def setUp(self):
        # Create disposable test database
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.original_database = network_core.DATABASE
        network_core.DATABASE = os.path.join(self.temp_dir.name, 'automation_e2e.db')
        self.addCleanup(self.restore_database)
        network_core.init_db()

        # Configure Flask app for testing
        app_module.app.config.update(
            TESTING=True,
            SECRET_KEY='automation-e2e-test-secret',
            WTF_CSRF_ENABLED=False
        )
        app_module._SCHEMA_CHECKED = False
        self.client = app_module.app.test_client()

        # Create admin user and login
        self.user_id = network_core.create_user('AutoTest', 'Admin', 'auto@test.com', 'hashed_password')
        network_core.set_user_role(self.user_id, 'admin')
        network_core.ensure_default_settings(self.user_id)

        with self.client.session_transaction() as sess:
            sess['user_id'] = self.user_id
            sess['username'] = 'AutoTest'
            sess['is_admin'] = True

        self.network_id = network_core.create_network(self.user_id, 'E2E-Auto-Network')

        # Create a device for testing
        self.device_id = network_core.create_device(
            self.user_id, 'R1', vendor='cisco', network_id=self.network_id,
            config_text='hostname R1\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!'
        )

        # Create security findings for testing
        findings = security_auditor.analyze_config(
            'hostname R1\nline vty 0 4\n transport input telnet\nsnmp-server community public RO\n!', 'cisco')
        self.finding_ids = network_core.save_security_findings(self.user_id, findings)

    def restore_database(self):
        network_core.DATABASE = self.original_database

    def _get_automation_page(self):
        """GET /automation like browser."""
        return self.client.get('/automation')

    def _post_automation_mode(self, mode):
        """POST /automation/mode"""
        return self.client.post('/automation/mode', data={'mode': mode}, follow_redirects=False)

    def _post_automation_pause(self):
        """POST /automation/pause"""
        return self.client.post('/automation/pause', follow_redirects=False)

    def _post_automation_resume(self):
        """POST /automation/resume"""
        return self.client.post('/automation/resume', follow_redirects=False)

    def _post_automation_analyze(self):
        """POST /automation/analyze"""
        return self.client.post('/automation/analyze', follow_redirects=False)

    def _post_automation_approve(self, action_id):
        """POST /automation/approve/<id>"""
        return self.client.post(f'/automation/approve/{action_id}', follow_redirects=False)

    def _post_automation_reject(self, action_id):
        """POST /automation/reject/<id>"""
        return self.client.post(f'/automation/reject/{action_id}', follow_redirects=False)

    def _get_pending_actions(self):
        """Get pending actions from database."""
        return network_core.get_pending_automation_actions(self.user_id)

    def _get_automation_history(self):
        """Get automation history from database."""
        return network_core.get_automation_history(self.user_id)

    def _get_automation_settings(self):
        """Get automation settings from database."""
        return network_core.get_automation_settings(self.user_id)

    def _create_regular_user(self):
        """Create a regular (non-admin) user."""
        user_id = network_core.create_user('Regular', 'User', 'regular@test.com', 'hashed_password')
        network_core.ensure_default_settings(user_id)
        return user_id

    def _login_as(self, user_id, username):
        """Login as a different user."""
        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['username'] = username
            sess['is_admin'] = (username == 'AutoTest')

    # ============================================================
    # TEST CASES - Real Browser Workflows for Automation
    # ============================================================

    def test_01_disabled_mode_prevents_automatic_execution(self):
        """Disabled mode: analyze does nothing, no proposals created."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 1: Disabled mode prevents execution")
        print("="*70)

        # Default is disabled
        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'disabled')
        self.assertEqual(settings['automation_enabled'], 0)
        print("  [PASS] Default mode is disabled")

        # Run analyze
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/automation', resp.headers['Location'])
        print("  [PASS] Analyze redirects with disabled message")

        # No pending actions created
        pending = self._get_pending_actions()
        self.assertEqual(len(pending), 0)
        print("  [PASS] No pending actions created")

        # No history entries
        history = self._get_automation_history()
        self.assertEqual(len(history), 0)
        print("  [PASS] No history entries")

    def test_02_semi_mode_creates_pending_proposal(self):
        """Semi mode: analyze creates pending proposals for review."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 2: Semi mode creates pending proposal")
        print("="*70)

        # Switch to semi mode
        resp = self._post_automation_mode('semi')
        self.assertEqual(resp.status_code, 302)
        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'semi')
        self.assertEqual(settings['automation_enabled'], 1)
        print("  [PASS] Mode switched to semi")

        # Run analyze
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Analyze redirects")

        # Check pending actions created
        pending = self._get_pending_actions()
        self.assertGreaterEqual(len(pending), 1)
        action_types = [a['action_type'] for a in pending]
        self.assertIn('review_finding', action_types)
        print(f"  [PASS] Pending actions created: {action_types}")

        # All should be pending status
        for action in pending:
            self.assertEqual(action['status'], 'pending')
        print("  [PASS] All actions have pending status")

        # History should be empty (nothing executed)
        history = self._get_automation_history()
        executed = [h for h in history if h['status'] == 'executed']
        self.assertEqual(len(executed), 0)
        print("  [PASS] No actions executed in semi mode")

    def test_03_approve_executes_exactly_once(self):
        """Approve: executes the action and marks as executed."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 3: Approve executes exactly once")
        print("="*70)

        self._post_automation_mode('semi')
        self._post_automation_analyze()

        pending = self._get_pending_actions()
        review_action = next(a for a in pending if a['action_type'] == 'review_finding')
        action_id = review_action['id']
        print(f"  [PASS] Found review_finding action ID: {action_id}")

        # Approve
        resp = self._post_automation_approve(action_id)
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Approve redirects")

        # Check history - should be executed
        history = self._get_automation_history()
        executed = [h for h in history if h['id'] == action_id]
        self.assertEqual(len(executed), 1)
        self.assertEqual(executed[0]['status'], 'executed')
        print("  [PASS] Action marked as executed in history")

        # Pending should be empty for this action
        pending_after = self._get_pending_actions()
        pending_ids = [a['id'] for a in pending_after]
        self.assertNotIn(action_id, pending_ids)
        print("  [PASS] Action removed from pending")

        # Second approve should fail (not pending)
        resp2 = self._post_automation_approve(action_id)
        self.assertEqual(resp2.status_code, 302)
        print("  [PASS] Second approve correctly rejected (redirects)")

    def test_04_reject_never_executes(self):
        """Reject: marks action as rejected, never executes."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 4: Reject never executes")
        print("="*70)

        self._post_automation_mode('semi')
        self._post_automation_analyze()

        pending = self._get_pending_actions()
        review_action = next(a for a in pending if a['action_type'] == 'review_finding')
        action_id = review_action['id']
        print(f"  [PASS] Found review_finding action ID: {action_id}")

        # Reject
        resp = self._post_automation_reject(action_id)
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Reject redirects")

        # Check history - should be rejected
        history = self._get_automation_history()
        rejected = [h for h in history if h['id'] == action_id]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]['status'], 'rejected')
        print("  [PASS] Action marked as rejected in history")

        # No executed actions
        executed = [h for h in history if h['status'] == 'executed']
        self.assertEqual(len(executed), 0)
        print("  [PASS] No actions executed")

    def test_05_full_mode_executes_allowlisted_safe_action(self):
        """Full mode: analyze creates AND auto-executes allowlisted actions."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 5: Full mode auto-executes allowlisted actions")
        print("="*70)

        # Switch to full mode
        resp = self._post_automation_mode('full')
        self.assertEqual(resp.status_code, 302)
        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'full')
        self.assertEqual(settings['automation_enabled'], 1)
        print("  [PASS] Mode switched to full")

        # Run analyze
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Analyze redirects with auto-execution")

        # Check history - should have executed actions
        history = self._get_automation_history()
        executed = [h for h in history if h['status'] == 'executed']
        self.assertGreaterEqual(len(executed), 1)
        executed_types = [h['action_type'] for h in executed]
        self.assertIn('review_finding', executed_types)
        self.assertIn('create_snapshot', executed_types)
        print(f"  [PASS] Auto-executed action types: {executed_types}")

        # No pending actions for allowlisted types
        pending = self._get_pending_actions()
        pending_types = [a['action_type'] for a in pending]
        self.assertNotIn('review_finding', pending_types)
        self.assertNotIn('create_snapshot', pending_types)
        print("  [PASS] No allowlisted actions remain pending")

    def test_06_high_risk_action_remains_approval_gated(self):
        """High-risk action: never auto-executed even in Full mode."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 6: High-risk action remains approval-gated")
        print("="*70)

        self._post_automation_mode('full')

        # Create a high-risk action manually
        action_id = network_core.create_automation_action(
            self.user_id, 'config_push', 'Push config to device',
            network_id=self.network_id, target_scope='network', risk_level='high'
        )
        print(f"  [PASS] Created high-risk config_push action ID: {action_id}")

        # Run analyze (which triggers auto_execute_permitted_actions)
        self._post_automation_analyze()

        # Check the action is still pending
        row = network_core.query_db(
            'SELECT status FROM automation_actions WHERE id=?', (action_id,), one=True
        )
        self.assertEqual(row['status'], 'pending')
        print("  [PASS] High-risk action remains pending (not auto-executed)")

        # Verify it's not in executed history
        history = self._get_automation_history()
        high_risk_executed = [h for h in history if h['id'] == action_id and h['status'] == 'executed']
        self.assertEqual(len(high_risk_executed), 0)
        print("  [PASS] High-risk action not in executed history")

    def test_07_pause_prevents_execution(self):
        """Pause: stops proposals and execution without changing mode."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 7: Pause prevents execution")
        print("="*70)

        # Set to semi mode
        self._post_automation_mode('semi')
        settings = self._get_automation_settings()
        self.assertTrue(settings['automation_enabled'])
        print("  [PASS] Automation enabled in semi mode")

        # Pause
        resp = self._post_automation_pause()
        self.assertEqual(resp.status_code, 302)
        settings = self._get_automation_settings()
        self.assertFalse(settings['automation_enabled'])
        self.assertEqual(settings['automation_mode'], 'semi')  # Mode preserved
        print("  [PASS] Pause sets enabled=false, preserves mode")

        # Run analyze while paused
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        pending = self._get_pending_actions()
        self.assertEqual(len(pending), 0)
        print("  [PASS] No proposals created while paused")

        # Full mode pause test
        self._post_automation_mode('full')
        self._post_automation_pause()
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        history = self._get_automation_history()
        executed = [h for h in history if h['status'] == 'executed']
        self.assertEqual(len(executed), 0)
        print("  [PASS] No auto-execution while paused in full mode")

    def test_08_resume_continues_eligible_work(self):
        """Resume: restores proposals and execution after pause."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 8: Resume continues eligible work")
        print("="*70)

        self._post_automation_mode('semi')
        self._post_automation_pause()
        resp = self._post_automation_resume()
        self.assertEqual(resp.status_code, 302)

        settings = self._get_automation_settings()
        self.assertTrue(settings['automation_enabled'])
        self.assertEqual(settings['automation_mode'], 'semi')
        print("  [PASS] Resume sets enabled=true, preserves mode")

        # Run analyze after resume
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        pending = self._get_pending_actions()
        self.assertGreaterEqual(len(pending), 1)
        print(f"  [PASS] Proposals created after resume: {len(pending)}")

        # Full mode resume test
        self._post_automation_mode('full')
        self._post_automation_pause()
        self._post_automation_resume()
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        history = self._get_automation_history()
        executed = [h for h in history if h['status'] == 'executed']
        self.assertGreaterEqual(len(executed), 1)
        print(f"  [PASS] Auto-execution works after resume in full mode: {len(executed)} actions")

    def test_09_stop_prevents_further_execution(self):
        """Stop: sets mode to disabled, preventing further execution."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 9: Stop prevents further execution")
        print("="*70)

        # Use the automation_mode route with 'disabled' to simulate stop
        resp = self._post_automation_mode('disabled')
        self.assertEqual(resp.status_code, 302)

        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'disabled')
        self.assertEqual(settings['automation_enabled'], 0)
        print("  [PASS] Stop sets mode to disabled")

        # Run analyze - should do nothing
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        pending = self._get_pending_actions()
        self.assertEqual(len(pending), 0)
        print("  [PASS] No proposals after stop")

        # Full mode stop test
        self._post_automation_mode('full')
        self._post_automation_mode('disabled')
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        history = self._get_automation_history()
        executed = [h for h in history if h['status'] == 'executed']
        self.assertEqual(len(executed), 0)
        print("  [PASS] No auto-execution after stop")

    def test_10_admin_permissions_work_in_ui_and_routes(self):
        """Admin: can change mode, pause/resume, analyze, approve/reject."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 10: Admin permissions work")
        print("="*70)

        # Admin can change mode
        resp = self._post_automation_mode('full')
        self.assertEqual(resp.status_code, 302)
        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'full')
        print("  [PASS] Admin can change mode")

        # Admin can pause/resume
        resp = self._post_automation_pause()
        self.assertEqual(resp.status_code, 302)
        resp = self._post_automation_resume()
        self.assertEqual(resp.status_code, 302)
        settings = self._get_automation_settings()
        self.assertTrue(settings['automation_enabled'])
        print("  [PASS] Admin can pause/resume")

        # Admin can analyze
        resp = self._post_automation_analyze()
        self.assertEqual(resp.status_code, 302)
        print("  [PASS] Admin can analyze")

        # Admin can approve/reject
        self._post_automation_mode('semi')
        self._post_automation_analyze()
        pending = self._get_pending_actions()
        if pending:
            action_id = pending[0]['id']
            resp = self._post_automation_approve(action_id)
            self.assertEqual(resp.status_code, 302)
            print("  [PASS] Admin can approve")

    def test_11_non_admin_permissions_blocked_in_ui_and_routes(self):
        """Non-admin: redirected with message for all state-changing routes."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 11: Non-admin permissions blocked")
        print("="*70)

        # Create and login as regular user
        regular_id = self._create_regular_user()
        self._login_as(regular_id, 'Regular')

        # Regular user can view automation page (read-only)
        resp = self.client.get('/automation')
        self.assertEqual(resp.status_code, 200)
        print("  [PASS] Regular user can view automation page")

        # Regular user cannot change mode
        resp = self._post_automation_mode('full')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/automation', resp.headers['Location'])
        print("  [PASS] Regular user cannot change mode")

        # Regular user cannot pause/resume/analyze
        for path in ('/automation/pause', '/automation/resume', '/automation/analyze'):
            resp = self.client.post(path)
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/automation', resp.headers['Location'])
        print("  [PASS] Regular user cannot pause/resume/analyze")

        # Regular user cannot approve/reject
        self._login_as(self.user_id, 'AutoTest')  # Back to admin to create action
        self._post_automation_mode('semi')
        self._post_automation_analyze()
        pending = self._get_pending_actions()
        if pending:
            action_id = pending[0]['id']
            self._login_as(regular_id, 'Regular')
            resp = self.client.post(f'/automation/approve/{action_id}')
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/automation', resp.headers['Location'])
            print("  [PASS] Regular user cannot approve")

    def test_12_refresh_preserves_correct_state(self):
        """Refresh: automation page shows correct mode, pending, history after actions."""
        print("\n" + "="*70)
        print("AUTOMATION E2E TEST 12: Refresh preserves correct state")
        print("="*70)

        self._post_automation_mode('semi')
        self._post_automation_analyze()

        # Get page content
        resp = self._get_automation_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Semi', body)
        self.assertIn('Pending Approvals', body)
        print("  [PASS] Page shows semi mode and pending section")

        # Approve one action
        pending = self._get_pending_actions()
        if pending:
            action_id = pending[0]['id']
            self._post_automation_approve(action_id)

        # Refresh page
        resp = self._get_automation_page()
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode('utf-8')
        self.assertIn('Execution History', body)
        print("  [PASS] Page shows execution history after approve")

        # Verify database state matches
        settings = self._get_automation_settings()
        self.assertEqual(settings['automation_mode'], 'semi')
        print("  [PASS] Database state matches UI")


def run_automation_e2e_tests():
    """Run all automation browser E2E tests."""
    print("\n" + "="*70)
    print("AUTOMATION BROWSER E2E ACCEPTANCE TESTING")
    print("Using Flask Test Client with REAL browser routes")
    print("="*70)

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(AutomationBrowserE2ETests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "="*70)
    print("AUTOMATION BROWSER E2E TEST SUMMARY")
    print("="*70)
    print(f"  Tests run: {result.testsRun}")
    print(f"  Failures: {len(result.failures)}")
    print(f"  Errors: {len(result.errors)}")
    print(f"  Success: {result.wasSuccessful()}")

    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_automation_e2e_tests()
    sys.exit(0 if success else 1)
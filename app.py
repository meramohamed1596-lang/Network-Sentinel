import os
import json
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from threading import Thread
from time import sleep
from flask import Flask, abort, redirect, render_template, request, session, url_for, flash, jsonify, current_app
from werkzeug.security import generate_password_hash, check_password_hash

import monitoring as monitoring_module
import network_core
import security_auditor
from network_core import (
    DATABASE,
    init_db,
    database_schema_ready,
    pending_schema_migrations,
    migration_instructions,
    query_db,
    parse_network_config,
    summarize_config_risk,
    build_fix_review,
    build_config_diff,
    build_remediation_preview,
    generate_device_config,
    analyze_config_devices,
    save_snapshot,
    add_log,
    get_backup_interval,
    ensure_default_settings,
    get_user_settings,
    update_user_settings,
    change_user_password,
    get_user_by_email,
    get_user_by_id,
    create_user,
    get_user_snapshots,
    get_snapshot_by_id,
    delete_snapshot,
    get_user_logs,
    save_user_config,
    get_last_config,
    compute_config_hash,
    create_network,
    get_user_networks,
    get_network_by_id,
    delete_network,
    create_device,
    get_user_devices,
    get_network_devices,
    get_unassigned_devices,
    get_device_by_id,
    assign_device_to_network,
    delete_device,
    save_device_config,
    get_device_config,
    get_device_config_versions,
    add_link,
    get_user_links,
    get_network_links,
    get_device_links,
    delete_link,
    run_network_simulation,
    get_latest_simulation,
    save_network_snapshot,
    get_user_network_snapshots,
    get_network_snapshot_by_id,
    restore_network_snapshot,
    delete_network_snapshot,
    create_alert,
    get_user_alerts,
    get_dashboard_metrics,
    resolve_alert,
    get_automation_settings,
    set_automation_mode,
    set_automation_enabled,
    analyze_and_propose_actions,
    auto_execute_permitted_actions,
    get_onboarding_dismissed,
    set_onboarding_dismissed,
    get_user_change_log,
    create_automation_action,
    get_pending_automation_actions,
    get_automation_history,
    approve_automation_action,
    reject_automation_action,
    execute_automation_action,
    save_security_findings,
    get_security_findings,
    get_security_finding,
    review_security_finding,
    get_monitoring_status,
    store_monitoring_event,
    get_monitoring_events,
    acknowledge_monitoring_event,
    AUTOMATION_MODES,
)

app = Flask(__name__, template_folder='network_sentinel/templates')
_app_secret = os.environ.get('SECRET_KEY')
if not _app_secret:
    _app_secret = os.urandom(24)
    import logging
    logging.getLogger(__name__).warning(
        'SECRET_KEY environment variable not set; using a randomly generated '
        'development key. Set SECRET_KEY for production.'
    )
app.config.from_mapping(
    SECRET_KEY=_app_secret,
    DATABASE=DATABASE,
)

_SCHEMA_CHECKED = False

# Per-(user, network) continuous monitor registry, shared by the
# monitoring routes and by tests that start monitors directly.
app._monitors = {}


def _get_monitor(user_id, network_id):
    monitors = getattr(app, '_monitors', None)
    if monitors is None:
        app._monitors = {}
        monitors = app._monitors
    key = (user_id, network_id)
    monitor = monitors.get(key)
    if monitor is None:
        monitor = monitoring_module.NetworkStateMonitor(network_core, user_id, network_id)
        monitors[key] = monitor
    return monitor


def _get_csrf_token():
    """Return the session CSRF token, generating one if needed."""
    if 'csrf_token' not in session:
        session['csrf_token'] = os.urandom(32).hex()
    return session['csrf_token']


REVIEW_NOT_FOUND_MESSAGE = (
    'This configuration has not been reviewed in this session, or it changed. '
    'Review it again before creating the network.'
)


def _validate_reviewed_config(config_text, form_risk_state):
    """Validate that a configuration was reviewed and hasn't changed.

    Returns (is_valid, flash_message). When invalid, the caller should flash
    the message and redirect to the configuration page.
    Empty config_text (network-only creation without a device) skips review.
    """
    if not config_text:
        return True, None

    review_hash = session.get('config_review_hash')
    if not review_hash:
        return False, REVIEW_NOT_FOUND_MESSAGE

    actual_hash = compute_config_hash(config_text)
    if actual_hash != review_hash:
        return False, REVIEW_NOT_FOUND_MESSAGE

    # The hash proves the submitted text is exactly what was reviewed. Judge
    # risk on that text itself: a configuration that was blocked as pasted
    # but was corrected through the fix review (and re-reviewed via
    # apply_fixes) must be allowed, while a still-blocked text must not.
    reviewed = parse_network_config(
        config_text,
        vendor=session.get('config_review_vendor', 'auto'),
    )
    effective_risk = summarize_config_risk(reviewed)['state']
    if effective_risk == 'blocked':
        return False, REVIEW_NOT_FOUND_MESSAGE
    session['config_review_risk_state'] = effective_risk

    return True, None


def _load_simulation(network_id, user_id):
    """Return the newest stored simulation result for a network."""
    if not network_id:
        return None
    run = get_latest_simulation(network_id, user_id)
    if not run:
        return None
    try:
        result = json.loads(run['result_data'] or '{}')
    except ValueError:
        return None
    result['run_id'] = run['id']
    result['created_at'] = run['created_at']
    return result



# =============================================================================
# DATABASE READINESS
# =============================================================================

@app.before_request
def ensure_database_upgrade():
    """Never touch the schema automatically; point the user at the migration."""
    global _SCHEMA_CHECKED
    if _SCHEMA_CHECKED or request.endpoint in ('static', 'login', 'register'):
        return None
    if database_schema_ready():
        _SCHEMA_CHECKED = True
        return None
    return render_template(
        'database_upgrade.html',
        pending_migrations=pending_schema_migrations(),
        migration_commands=migration_instructions(),
    ), 503


@app.before_request
def csrf_protect():
    """Validate CSRF token on state-changing requests."""
    if current_app.config.get('TESTING'):
        return None
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        if request.endpoint == 'api_validate':
            return None
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
        if not token or not form_token or token != form_token:
            if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({'error': 'CSRF token validation failed'}), 400
            flash('Invalid security token. Please try again.', 'danger')
            return redirect(request.referrer or url_for('dashboard'))


# =============================================================================
# BACKGROUND WORKER: Auto Backup
# =============================================================================

def backup_worker():
    while True:
        with app.app_context():
            try:
                users = query_db('SELECT id FROM users')
                if users:
                    for user in users:
                        interval = get_backup_interval(user['id'])
                        recent = query_db(
                            'SELECT created_at FROM snapshots WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
                            (user['id'],), one=True
                        )
                        if recent is None or datetime.fromisoformat(recent['created_at']) + timedelta(minutes=interval) <= datetime.now():
                            config = query_db('SELECT config_text FROM configs WHERE user_id = ? ORDER BY updated_at DESC LIMIT 1', (user['id'],), one=True)
                            if config:
                                save_snapshot(user['id'], f'Auto backup {datetime.now().strftime("%Y-%m-%d %H:%M")}', config['config_text'], snapshot_type='auto')
            except Exception as e:
                print(f"Error in backup worker: {e}")
        sleep(60)


backup_thread = None


def start_backup_worker():
    """Start the backup worker once for direct app runs."""
    global backup_thread
    if os.environ.get('NETWORK_SENTINEL_DISABLE_BACKUP_WORKER') == '1':
        return None
    if backup_thread and backup_thread.is_alive():
        return backup_thread
    backup_thread = Thread(target=backup_worker, daemon=True)
    backup_thread.start()
    return backup_thread


# =============================================================================
# AUTH DECORATORS
# =============================================================================

def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return view(**kwargs)
    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        user = get_user_by_id(session['user_id'])
        if user['role'] != 'admin':
            flash('Access denied. Admin only.', 'danger')
            return redirect(url_for('dashboard'))
        return view(**kwargs)
    return wrapped_view


def automation_admin_required(view):
    """Gate automation state changes to admins, bouncing back to Automation."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        user = get_user_by_id(session['user_id'])
        if user['role'] != 'admin':
            flash('Access denied. Admin only.', 'danger')
            return redirect(url_for('automation'))
        return view(**kwargs)
    return wrapped_view


# =============================================================================
# CONTEXT PROCESSOR - inject global template variables
# =============================================================================

@app.context_processor
def inject_globals():
    if 'user_id' not in session:
        return dict(current_user=None, user_settings=None, unread_alerts=0, user_devices=[], csrf_token=_get_csrf_token)
    try:
        user = get_user_by_id(session['user_id'])
        settings = get_user_settings(session['user_id']) if user else None
        alerts = get_user_alerts(session['user_id'], resolved=0) if user else []
        devices = get_user_devices(session['user_id']) if user else []
    except sqlite3.Error:
        # An unmigrated database has no networks table yet; keep the page
        # renderable so the upgrade notice can be shown instead of an error.
        return dict(current_user=None, user_settings=None, unread_alerts=0, user_devices=[], csrf_token=_get_csrf_token)
    return dict(
        current_user=user,
        user_settings=settings,
        unread_alerts=len(alerts) if alerts else 0,
        user_devices=devices,
        csrf_token=_get_csrf_token,
    )


# =============================================================================
# AUTH ROUTES
# =============================================================================

@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        user = get_user_by_email(email)
        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['name']
            add_log(user['id'], 'login', 'User logged in', request.remote_addr)
            ensure_default_settings(user['id'])
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.', 'danger')
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name'].strip()
        company = request.form['company'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        if not all([name, company, email, password]):
            flash('All fields are required.', 'danger')
            return render_template('register.html')

        if get_user_by_email(email):
            flash('Email already registered.', 'warning')
            return render_template('register.html')

        user_id = create_user(name, company, email, generate_password_hash(password))
        add_log(user_id, 'register', f'New account created for {name} ({company})')
        flash('Account created! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/logout')
def logout():
    if 'user_id' in session:
        add_log(session['user_id'], 'logout', 'User logged out')
    session.clear()
    return redirect(url_for('login'))


# =============================================================================
# DASHBOARD
# =============================================================================

@app.route('/guide')
def guide():
    return render_template('guide.html')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user_id = session['user_id']
    user = get_user_by_id(user_id)
    settings = get_user_settings(user_id)
    logs = get_user_logs(user_id, limit=10)
    snapshots = get_user_snapshots(user_id)
    network_snapshots = get_user_network_snapshots(user_id)
    networks = get_user_networks(user_id)
    devices = get_user_devices(user_id)
    links = get_user_links(user_id)
    alerts = get_user_alerts(user_id, resolved=0)
    metrics = get_dashboard_metrics(user_id)
    recent_snapshot = network_snapshots[0] if network_snapshots else None

    return render_template('dashboard.html',
                           user=user,
                           settings=settings,
                           show_onboarding=not get_onboarding_dismissed(user_id),
                           logs=logs,
                           log_count=len(get_user_logs(user_id)),
                           snapshots=network_snapshots,
                           snapshot_count=len(network_snapshots),
                           recent_snapshot=recent_snapshot,
                           networks=networks,
                           network_count=len(networks),
                           devices=devices,
                           device_count=len(devices),
                           links=links,
                           alerts=alerts,
                           alert_count=len(alerts),
                           metrics=metrics)


# =============================================================================
# CONFIGURATION - Command Validation & Auto-Fix
# =============================================================================

@app.route('/configuration', methods=['GET', 'POST'])
@login_required
def configuration():
    user_id = session['user_id']
    result = None
    risk_summary = None
    fix_review = []
    config_diff = []
    submitted_config = ''
    vendor = request.form.get('vendor', 'auto') if request.method == 'POST' else 'auto'
    selected_device_id = request.form.get('device_id', '')

    if request.method == 'POST':
        raw_config = request.form.get('raw_config', '')
        vendor = request.form.get('vendor', 'auto')

        # Check for file upload
        uploaded_file = request.files.get('config_file')
        if uploaded_file and uploaded_file.filename:
            try:
                file_content = uploaded_file.read().decode('utf-8', errors='replace')
                if file_content.strip():
                    raw_config = file_content
                    flash(f'File "{uploaded_file.filename}" loaded successfully.', 'success')
            except Exception as e:
                flash(f'Error reading file: {e}', 'danger')

        # If device selected, load its vendor
        if selected_device_id.isdigit():
            device = get_device_by_id(int(selected_device_id), user_id)
            if device and vendor == 'auto':
                vendor = device['vendor']

        if not raw_config.strip():
            flash('Please enter network commands or upload a config file.', 'warning')
            return redirect(url_for('configuration'))

        submitted_config = raw_config

        # Parse and validate
        result = parse_network_config(raw_config, vendor=vendor)
        risk_summary = summarize_config_risk(result)
        fix_review = build_fix_review(result)
        config_diff = build_config_diff(raw_config, result['corrected'])
        save_user_config(user_id, raw_config)
        # Store review hash in session so create routes can verify the config
        # was reviewed and hasn't changed since analysis.
        session['config_review_hash'] = compute_config_hash(result['corrected'])
        session['config_review_risk_state'] = risk_summary['state']
        session['config_review_vendor'] = result['vendor']
        add_log(
            user_id,
            'configuration',
            f'Validated {result["total_lines"]} commands '
            f'(Vendor: {result["vendor"]}, Risk: {risk_summary["label"]} {risk_summary["score"]}/100)',
            request.remote_addr,
        )

        alert_device_id = int(selected_device_id) if selected_device_id.isdigit() else None
        if alert_device_id and not get_device_by_id(alert_device_id, user_id):
            alert_device_id = None
        if risk_summary['state'] == 'blocked':
            create_alert(
                user_id,
                alert_device_id,
                'config_blocked',
                'error',
                f'{result["error_count"]} blocking error(s) found in last configuration check',
            )
        elif risk_summary['state'] == 'warning':
            create_alert(
                user_id,
                alert_device_id,
                'config_warning',
                'warning',
                f'{result["warning_count"]} warning(s) found in last configuration check',
            )

    # Load last config
    last_config = get_last_config(user_id)
    last_config_text = last_config['config_text'] if last_config else ''

    devices = get_user_devices(user_id)
    networks = get_user_networks(user_id)

    final_config = result['corrected'] if result else ''
    detected_devices = []
    if result:
        detected_devices = analyze_config_devices(final_config, vendor=result['vendor'])

    return render_template('configuration.html',
                           result=result,
                           risk_summary=risk_summary,
                           fix_review=fix_review,
                           config_diff=config_diff,
                           submitted_config=submitted_config,
                           final_config=final_config,
                           last_config=last_config_text,
                           selected_vendor=vendor,
                           devices=devices,
                           networks=networks,
                           detected_devices=detected_devices,
                           auto_settings=get_automation_settings(user_id),
                           selected_device_id=selected_device_id)


@app.route('/configuration/snapshot', methods=['POST'])
@login_required
def create_change_snapshot():
    """Save a reviewed change snapshot of the configuration text."""
    user_id = session['user_id']
    name = request.form.get('snapshot_name', '').strip()
    original_config = request.form.get('original_config', '')
    corrected_config = request.form.get('corrected_config', '')
    vendor = request.form.get('vendor', 'unknown')
    risk_state = request.form.get('risk_state', 'unknown')
    device_id = request.form.get('device_id', '').strip()

    config_text = corrected_config.strip() or original_config.strip()
    if not config_text:
        flash('No configuration is available to snapshot.', 'warning')
        return redirect(url_for('configuration'))

    device_name = None
    if device_id.isdigit():
        device = get_device_by_id(int(device_id), user_id)
        if device:
            device_name = device['name']

    if not name:
        name = f'Change snapshot {datetime.now().strftime("%Y-%m-%d %H:%M")}'

    save_snapshot(
        user_id,
        name,
        config_text,
        device_name=device_name,
        snapshot_type='change',
    )
    add_log(
        user_id,
        'change_snapshot',
        f'Created change snapshot "{name}" for {device_name or "general config"} '
        f'({vendor}, risk {risk_state})',
        request.remote_addr,
    )
    flash(f'Change snapshot "{name}" saved.', 'success')
    return redirect(url_for('configuration'))


@app.route('/configuration/apply_fixes', methods=['POST'])
@login_required
def apply_fixes_route():
    """Apply only the approved subset of suggested corrections.

    The original submitted text stays the diff base; unapproved lines are
    preserved exactly. The partially corrected text becomes the new
    reviewed configuration (session hash + risk state updated) so it can
    be created, while a still-blocked result stays flagged as blocked.
    """
    user_id = session['user_id']
    raw_config = request.form.get('raw_config', '')
    vendor = request.form.get('vendor', 'auto')
    selected_device_id = request.form.get('device_id', '')
    approved = set()
    for value in request.form.getlist('approved_fix'):
        try:
            approved.add(int(value))
        except (TypeError, ValueError):
            continue

    result = parse_network_config(raw_config, vendor=vendor)
    fixes_by_line = {
        item['line_number']: item['suggested_line']
        for item in build_fix_review(result)
    }
    partial_lines = raw_config.splitlines()
    applied = 0
    for line_number in sorted(approved):
        if line_number in fixes_by_line and 1 <= line_number <= len(partial_lines):
            partial_lines[line_number - 1] = fixes_by_line[line_number]
            applied += 1
    partial_text = '\n'.join(partial_lines)
    if raw_config.endswith('\n') and partial_text:
        partial_text += '\n'

    reparsed = parse_network_config(partial_text, vendor=result['vendor'])
    risk_summary = summarize_config_risk(reparsed)
    result['corrected'] = partial_text

    session['config_review_hash'] = compute_config_hash(partial_text)
    session['config_review_risk_state'] = risk_summary['state']
    session['config_review_vendor'] = result['vendor']
    add_log(
        user_id,
        'configuration_apply_fixes',
        f'Applied {applied} approved correction(s) (Vendor: {result["vendor"]}, '
        f'Risk: {risk_summary["label"]} {risk_summary["score"]}/100)',
        request.remote_addr,
    )
    flash(f'Applied {applied} approved correction(s). Review the result before creating.', 'success')

    last_config = get_last_config(user_id)
    return render_template('configuration.html',
                           result=result,
                           risk_summary=risk_summary,
                           fix_review=build_fix_review(reparsed),
                           config_diff=build_config_diff(raw_config, partial_text),
                           submitted_config=raw_config,
                           final_config=partial_text,
                           last_config=last_config['config_text'] if last_config else '',
                           selected_vendor=vendor,
                           devices=get_user_devices(user_id),
                           networks=get_user_networks(user_id),
                           detected_devices=analyze_config_devices(partial_text, vendor=result['vendor']),
                           auto_settings=get_automation_settings(user_id),
                           selected_device_id=selected_device_id)


@app.route('/configuration/automation_full_workflow', methods=['POST'])
@automation_admin_required
def automation_full_workflow():
    """Propose a full automation workflow action for approval.

    Nothing is created here: the action stays pending until an admin
    approves it on the Automation page, where the internal executor
    builds the network and runs the simulation.
    """
    user_id = session['user_id']
    config_text = request.form.get('config_text', '')
    network_name = request.form.get('network_name', '').strip() or 'Automated Network'
    if not config_text.strip():
        flash('No configuration is available for the automation workflow.', 'warning')
        return redirect(url_for('configuration'))
    create_automation_action(
        user_id,
        'full_automation_workflow',
        f'Run full automation workflow to create "{network_name}"',
        target_scope='network',
        risk_level='medium',
        proposed_config=json.dumps({
            'config_text': config_text,
            'network_name': network_name,
        }),
    )
    add_log(user_id, 'automation_full_workflow_proposed',
            f'Proposed full automation workflow for "{network_name}"',
            request.remote_addr)
    flash('Full automation workflow proposed. Approve it on the Automation page to run it.', 'success')
    return redirect(url_for('automation'))


@app.route('/configuration/create_network', methods=['POST'])
@login_required
def create_network_route():
    """Create a network, optionally with the reviewed device configuration."""
    user_id = session['user_id']
    config_text = request.form.get('config_text', '').strip()
    device_name = request.form.get('device_name', '').strip()
    risk_state = request.form.get('risk_state', '')

    valid, message = _validate_reviewed_config(config_text, risk_state)
    if not valid:
        flash(message, 'danger')
        return redirect(url_for('configuration'))

    try:
        network_id = create_network(
            user_id,
            request.form.get('network_name', ''),
            request.form.get('description', ''),
        )
        if device_name:
            create_device(
                user_id,
                device_name,
                device_type=request.form.get('device_type', 'router'),
                vendor=request.form.get('vendor', 'cisco'),
                ip_address=request.form.get('ip_address', ''),
                network_id=network_id,
                config_text=config_text or None,
                source='configuration',
            )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('configuration'))

    add_log(
        user_id,
        'create_network',
        f'Created network from reviewed configuration (device: {device_name or "none"})',
        request.remote_addr,
    )
    flash('Network created. Review it on the Topology page.', 'success')
    return redirect(url_for('topology', network_id=network_id))


@app.route('/configuration/create_device', methods=['POST'])
@login_required
def create_device_route():
    """Create a single device from the reviewed configuration."""
    user_id = session['user_id']
    config_text = request.form.get('config_text', '').strip()
    network_id = request.form.get('network_id', '').strip()

    valid, message = _validate_reviewed_config(config_text, '')
    if not valid:
        flash(message, 'danger')
        return redirect(url_for('configuration'))

    try:
        device_id = create_device(
            user_id,
            request.form.get('device_name', ''),
            device_type=request.form.get('device_type', 'router'),
            vendor=request.form.get('vendor', 'cisco'),
            ip_address=request.form.get('ip_address', ''),
            network_id=int(network_id) if network_id.isdigit() else None,
            config_text=config_text or None,
            source='configuration',
        )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('configuration'))

    add_log(user_id, 'create_device', f'Created device from reviewed configuration #{device_id}',
            request.remote_addr)
    flash('Device created with its complete configuration.', 'success')
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/configuration/create_network_devices', methods=['POST'])
@login_required
def create_network_devices_route():
    """Create a network plus every device block found in the configuration."""
    user_id = session['user_id']
    config_text = request.form.get('multi_config', '')
    vendor = request.form.get('vendor', 'auto')
    risk_state = request.form.get('risk_state', '')

    valid, message = _validate_reviewed_config(config_text, risk_state)
    if not valid:
        flash(message, 'danger')
        return redirect(url_for('configuration'))

    blocks = analyze_config_devices(config_text, vendor=vendor)

    if not blocks:
        flash('No device blocks were found in this configuration.', 'warning')
        return redirect(url_for('configuration'))

    try:
        network_id = create_network(
            user_id,
            request.form.get('network_name', ''),
            request.form.get('description', ''),
        )
        for block in blocks:
            create_device(
                user_id,
                block['name'],
                device_type=block['device_type'],
                vendor=block['vendor'],
                network_id=network_id,
                config_text=block['config_text'],
                source='configuration',
            )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('configuration'))

    add_log(
        user_id,
        'create_network_devices',
        f'Created network with {len(blocks)} device(s) from reviewed configuration',
        request.remote_addr,
    )
    flash(f'Network created with {len(blocks)} device(s).', 'success')
    return redirect(url_for('topology', network_id=network_id))


@app.route('/configuration/save_device/<int:device_id>', methods=['POST'])
@login_required
def save_reviewed_config(device_id):
    """Store the reviewed configuration as a new version of a saved device."""
    user_id = session['user_id']
    config_text = request.form.get('config_text', '')

    try:
        version = save_device_config(device_id, user_id, config_text, source='configuration')
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('configuration'))

    add_log(user_id, 'save_device_config',
            f'Saved configuration version {version} for device #{device_id}',
            request.remote_addr)
    flash(f'Configuration saved as version {version}.', 'success')
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/configuration/generate', methods=['POST'])
@login_required
def generate_config():
    """Generate a baseline configuration template."""
    user_id = session['user_id']
    vendor = request.form.get('vendor', 'cisco')
    device_type = request.form.get('device_type', 'router')
    hostname = request.form.get('hostname', 'Router1')

    interfaces = []
    iface_count = int(request.form.get('interface_count', 2))
    for i in range(iface_count):
        iface_name = request.form.get(f'iface_name_{i}', f'GigabitEthernet0/{i}')
        iface_ip = request.form.get(f'iface_ip_{i}', '')
        iface_mask = request.form.get(f'iface_mask_{i}', '255.255.255.0')
        iface_desc = request.form.get(f'iface_desc_{i}', '')
        if iface_ip:
            interfaces.append({
                'name': iface_name,
                'ip': iface_ip,
                'mask': iface_mask,
                'description': iface_desc,
            })

    config = generate_device_config(vendor, device_type, hostname, interfaces)
    add_log(user_id, 'generate_config', f'Generated {vendor} config for {hostname}')
    return jsonify({'success': True, 'config': config})


# =============================================================================
# DEVICES
# =============================================================================

@app.route('/devices')
@login_required
def devices():
    user_id = session['user_id']
    user_devices = get_user_devices(user_id)
    networks = get_user_networks(user_id)
    links = get_user_links(user_id)
    return render_template('devices.html', devices=user_devices, networks=networks, links=links)


@app.route('/devices/add', methods=['GET', 'POST'])
@login_required
def add_device_route():
    user_id = session['user_id']

    if request.method == 'POST':
        name = request.form['name'].strip()
        device_type = request.form['device_type']
        vendor = request.form.get('vendor', 'cisco')
        ip_address = request.form.get('ip_address', '').strip() or None
        network_id = request.form.get('network_id', '').strip()
        config_text = request.form.get('config_text', '')

        try:
            device_id = create_device(
                user_id,
                name,
                device_type=device_type,
                vendor=vendor,
                ip_address=ip_address,
                network_id=int(network_id) if network_id.isdigit() else None,
                config_text=config_text or None,
                source='manual',
            )
        except ValueError as exc:
            flash(str(exc), 'danger')
            return redirect(url_for('add_device_route'))

        add_log(user_id, 'add_device', f'Added device: {name} ({vendor} {device_type})', request.remote_addr)
        flash(f'Device "{name}" added successfully.', 'success')
        return redirect(url_for('device_detail', device_id=device_id))

    return render_template('add_device.html', networks=get_user_networks(user_id))


@app.route('/devices/<int:device_id>')
@login_required
def device_detail(device_id):
    user_id = session['user_id']
    device = get_device_by_id(device_id, user_id)
    if not device:
        flash('Device not found.', 'danger')
        return redirect(url_for('devices'))

    config = get_device_config(device_id, user_id)
    config_versions = get_device_config_versions(device_id, user_id, limit=10)
    links = get_device_links(device_id, user_id)

    simulation = _load_simulation(device['network_id'], user_id)
    device_report = None
    if simulation:
        device_report = next(
            (entry for entry in simulation.get('devices', []) if entry.get('id') == device_id),
            None,
        )

    return render_template('device_detail.html',
                           device=device,
                           config=config,
                           config_versions=config_versions,
                           links=links,
                           networks=get_user_networks(user_id),
                           simulation=simulation,
                           device_report=device_report)


@app.route('/devices/<int:device_id>/config', methods=['POST'])
@login_required
def update_device_config(device_id):
    user_id = session['user_id']
    config_text = request.form.get('config_text', '')

    try:
        version = save_device_config(device_id, user_id, config_text, source='manual')
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('device_detail', device_id=device_id))

    add_log(user_id, 'save_device_config',
            f'Saved configuration version {version} for device #{device_id}',
            request.remote_addr)
    flash(f'Configuration saved as version {version}.', 'success')
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/devices/<int:device_id>/assign', methods=['POST'])
@login_required
def assign_device_route(device_id):
    """Attach a legacy device without a network to one of the user's networks."""
    user_id = session['user_id']
    network_id = request.form.get('network_id', '').strip()

    if not network_id.isdigit():
        flash('Select a network first.', 'warning')
        return redirect(url_for('device_detail', device_id=device_id))

    try:
        assign_device_to_network(device_id, user_id, int(network_id))
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('device_detail', device_id=device_id))

    add_log(user_id, 'assign_device', f'Assigned device #{device_id} to network #{network_id}',
            request.remote_addr)
    flash('Device added to the network.', 'success')
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/devices/<int:device_id>/delete', methods=['POST'])
@login_required
def delete_device_route(device_id):
    user_id = session['user_id']
    device = get_device_by_id(device_id, user_id)
    if not device:
        flash('Device not found.', 'danger')
        return redirect(url_for('devices'))

    add_log(user_id, 'delete_device', f'Deleted device: {device["name"]}', request.remote_addr)
    delete_device(device_id, user_id)
    flash(f'Device "{device["name"]}" deleted.', 'success')
    return redirect(url_for('devices'))


# =============================================================================
# TOPOLOGY
# =============================================================================

@app.route('/topology')
@login_required
def topology():
    user_id = session['user_id']
    networks = get_user_networks(user_id)
    selected_id = request.args.get('network_id', type=int)

    selected_network = None
    if selected_id:
        selected_network = get_network_by_id(selected_id, user_id)
        if not selected_network:
            flash('Network not found.', 'danger')
            return redirect(url_for('topology'))
    elif networks:
        selected_network = get_network_by_id(networks[0]['id'], user_id)

    network_devices = []
    network_links = []
    if selected_network:
        network_devices = get_network_devices(selected_network['id'], user_id)
        network_links = get_network_links(selected_network['id'], user_id)

    simulation = _load_simulation(
        selected_network['id'] if selected_network else None, user_id
    )

    topology_data = {
        'nodes': [
            {
                'id': device['id'],
                'name': device['name'],
                'vendor': device['vendor'],
                'type': device['device_type'],
                'ip': device['ip_address'],
                'status': device['status'],
            }
            for device in network_devices
        ],
        'links': [
            {
                'source': link['source_device_id'],
                'target': link['target_device_id'],
                'status': link['link_status'],
            }
            for link in network_links
        ],
    }

    return render_template('topology.html',
                           networks=networks,
                           network=selected_network,
                           devices=network_devices,
                           links=network_links,
                           unassigned_devices=get_unassigned_devices(user_id),
                           simulation=simulation,
                           topology_data=topology_data)


@app.route('/networks/create', methods=['POST'])
@login_required
def create_network_from_topology():
    user_id = session['user_id']
    try:
        network_id = create_network(
            user_id,
            request.form.get('network_name', ''),
            request.form.get('description', ''),
        )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('topology'))

    add_log(user_id, 'create_network', 'Created an empty network', request.remote_addr)
    flash('Network created. Add devices from the Configuration page.', 'success')
    return redirect(url_for('topology', network_id=network_id))


@app.route('/networks/<int:network_id>/simulate', methods=['POST'])
@login_required
def simulate_network_route(network_id):
    user_id = session['user_id']
    try:
        result = run_network_simulation(network_id, user_id)
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('topology'))

    summary = result['summary']
    add_log(
        user_id,
        'simulate_network',
        f'Simulated network #{network_id}: {summary["pairs_reachable"]}/'
        f'{summary["pairs_tested"]} reachable, {summary["links_up"]} link(s) up',
        request.remote_addr,
    )
    flash(
        f'Simulation finished: {summary["links_up"]}/{summary["link_count"]} link(s) up, '
        f'{summary["pairs_reachable"]}/{summary["pairs_tested"]} device pair(s) reachable.',
        'success',
    )
    return redirect(url_for('topology', network_id=network_id))


@app.route('/networks/<int:network_id>/snapshot', methods=['POST'])
@login_required
def snapshot_network_route(network_id):
    user_id = session['user_id']
    try:
        snapshot_id = save_network_snapshot(
            network_id, user_id, request.form.get('snapshot_name', '')
        )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('topology', network_id=network_id))

    add_log(user_id, 'network_snapshot', f'Saved full network snapshot #{snapshot_id}',
            request.remote_addr)
    flash('Full network snapshot saved. It can be restored from the Snapshots page.', 'success')
    return redirect(url_for('snapshots'))


@app.route('/networks/<int:network_id>/delete', methods=['POST'])
@login_required
def delete_network_route(network_id):
    user_id = session['user_id']
    try:
        delete_network(network_id, user_id)
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('topology'))

    add_log(user_id, 'delete_network', f'Deleted network #{network_id}', request.remote_addr)
    flash('Network deleted together with its devices, links, snapshots and '
          'simulation history.', 'success')
    return redirect(url_for('topology'))


@app.route('/topology/add_link', methods=['POST'])
@login_required
def add_link_route():
    user_id = session['user_id']
    source_id = request.form.get('source_device_id', '')
    target_id = request.form.get('target_device_id', '')
    source_iface = request.form.get('source_interface', '')
    target_iface = request.form.get('target_interface', '')
    network_id = request.form.get('network_id', '').strip()

    try:
        add_link(
            user_id,
            int(source_id) if source_id.isdigit() else None,
            int(target_id) if target_id.isdigit() else None,
            source_iface,
            target_iface,
            int(network_id) if network_id.isdigit() else None,
        )
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('topology', network_id=network_id or None))

    add_log(user_id, 'add_link', 'Added a topology link', request.remote_addr)
    flash('Link added successfully.', 'success')
    return redirect(url_for('topology', network_id=network_id or None))


@app.route('/topology/delete_link/<int:link_id>', methods=['POST'])
@login_required
def delete_link_route(link_id):
    user_id = session['user_id']
    if delete_link(link_id, user_id):
        add_log(user_id, 'delete_link', f'Deleted link #{link_id}', request.remote_addr)
        flash('Link deleted.', 'success')
    else:
        flash('Link not found.', 'danger')
    return redirect(request.referrer or url_for('topology'))


# =============================================================================
# SNAPSHOTS
# =============================================================================

@app.route('/snapshots')
@login_required
def snapshots():
    user_id = session['user_id']

    network_snapshots = []
    for snapshot in get_user_network_snapshots(user_id):
        try:
            payload = json.loads(snapshot['snapshot_data'] or '{}')
        except ValueError:
            payload = {}
        record = dict(snapshot)
        record['device_count'] = len(payload.get('devices') or [])
        record['link_count'] = len(payload.get('links') or [])
        record.pop('snapshot_data', None)
        network_snapshots.append(record)

    return render_template(
        'snapshots.html',
        network_snapshots=network_snapshots,
        snapshots=get_user_snapshots(user_id),
        networks=get_user_networks(user_id),
    )


@app.route('/snapshots/restore_network/<int:snapshot_id>', methods=['POST'])
@login_required
def restore_network_snapshot_route(snapshot_id):
    user_id = session['user_id']
    try:
        result = restore_network_snapshot(snapshot_id, user_id)
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('snapshots'))

    add_log(
        user_id,
        'restore_network_snapshot',
        f'Restored network "{result["network_name"]}" from snapshot #{snapshot_id}',
        request.remote_addr,
    )
    flash(
        f'Snapshot restored: {result["device_count"]} device(s), '
        f'{result["link_count"]} link(s), {result["alerts_reassigned"]} alert(s) '
        f're-linked. Previous simulation results were cleared.',
        'success',
    )
    return redirect(url_for('topology', network_id=result['network_id']))


@app.route('/snapshots/delete_network/<int:snapshot_id>', methods=['POST'])
@login_required
def delete_network_snapshot_route(snapshot_id):
    user_id = session['user_id']
    snapshot = get_network_snapshot_by_id(snapshot_id, user_id)
    if snapshot and delete_network_snapshot(snapshot_id, user_id):
        add_log(user_id, 'delete_network_snapshot',
                f'Deleted network snapshot: {snapshot["name"]}', request.remote_addr)
        flash(f'Snapshot "{snapshot["name"]}" deleted.', 'success')
    else:
        flash('Snapshot not found.', 'danger')
    return redirect(url_for('snapshots'))


@app.route('/snapshots/restore/<int:snapshot_id>', methods=['POST'])
@login_required
def restore_snapshot(snapshot_id):
    """Restore a legacy configuration snapshot into the config editor."""
    user_id = session['user_id']
    snapshot = get_snapshot_by_id(snapshot_id, user_id)
    if snapshot:
        save_user_config(user_id, snapshot['config_text'])
        add_log(user_id, 'restore_snapshot', f'Restored snapshot: {snapshot["name"]}', request.remote_addr)
        flash(f'Snapshot "{snapshot["name"]}" restored successfully.', 'success')
    else:
        flash('Snapshot not found.', 'danger')
    return redirect(url_for('snapshots'))


@app.route('/snapshots/delete/<int:snapshot_id>', methods=['POST'])
@login_required
def delete_snapshot_route(snapshot_id):
    user_id = session['user_id']
    snapshot = get_snapshot_by_id(snapshot_id, user_id)
    if snapshot:
        add_log(user_id, 'delete_snapshot', f'Deleted snapshot: {snapshot["name"]}', request.remote_addr)
        delete_snapshot(snapshot_id, user_id)
        flash(f'Snapshot "{snapshot["name"]}" deleted.', 'success')
    return redirect(url_for('snapshots'))


@app.route('/snapshots/backup_now', methods=['POST'])
@login_required
def backup_now():
    user_id = session['user_id']
    config = get_last_config(user_id)
    if config:
        save_snapshot(user_id, f'Manual backup {datetime.now().strftime("%Y-%m-%d %H:%M")}',
                      config['config_text'], snapshot_type='manual')
        add_log(user_id, 'manual_backup', 'Manual backup saved', request.remote_addr)
        flash('Backup saved successfully.', 'success')
    else:
        flash('No configuration to backup.', 'warning')
    return redirect(url_for('snapshots'))


# =============================================================================
# LOGS
# =============================================================================

@app.route('/logs')
@login_required
def logs():
    user_id = session['user_id']
    user = get_user_by_id(user_id)
    user_logs = get_user_logs(user_id, limit=500)
    return render_template('logs.html', logs=user_logs, user=user)


# =============================================================================
# ALERTS
# =============================================================================

@app.route('/alerts')
@login_required
def alerts():
    user_id = session['user_id']
    user_alerts = get_user_alerts(user_id)
    return render_template('alerts.html', alerts=user_alerts)


@app.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@login_required
def resolve_alert_route(alert_id):
    user_id = session['user_id']
    resolve_alert(alert_id, user_id)
    add_log(user_id, 'resolve_alert', f'Resolved alert #{alert_id}', request.remote_addr)
    flash('Alert resolved.', 'success')
    return redirect(url_for('alerts'))


# =============================================================================
# SETTINGS
# =============================================================================

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    user_id = session['user_id']
    user_settings = get_user_settings(user_id)

    if request.method == 'POST':
        backup_minutes = int(request.form.get('backup_minutes', 15))
        auto_remediate = 1 if request.form.get('auto_remediate') else 0
        automation_mode = request.form.get('automation_mode', 'disabled')
        if automation_mode not in AUTOMATION_MODES:
            automation_mode = 'disabled'
        monitoring_enabled = 1 if request.form.get('monitoring_enabled') else 0
        tshark_enabled = 1 if request.form.get('tshark_enabled') else 0
        suricata_enabled = 1 if request.form.get('suricata_enabled') else 0
        alert_threshold = request.form.get('alert_threshold', 'medium')

        # Password change
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        if current_password or new_password or confirm_password:
            user = get_user_by_id(user_id)
            if user and check_password_hash(user['password_hash'], current_password):
                if new_password == confirm_password:
                    new_hash = generate_password_hash(new_password)
                    change_user_password(user_id, new_hash)
                    flash('Password changed successfully.', 'success')
                else:
                    flash('New password and confirmation do not match.', 'danger')
                    return redirect(url_for('settings'))
            else:
                flash('Current password is incorrect.', 'danger')
                return redirect(url_for('settings'))

        update_user_settings(user_id,
                             backup_minutes=backup_minutes,
                             auto_remediate=auto_remediate,
                             automation_mode=automation_mode,
                             automation_enabled=1 if automation_mode != 'disabled' else 0,
                             monitoring_enabled=monitoring_enabled,
                             tshark_enabled=tshark_enabled,
                             suricata_enabled=suricata_enabled,
                             alert_threshold=alert_threshold)

        add_log(user_id, 'update_settings', 'Settings updated', request.remote_addr)
        flash('Settings saved successfully.', 'success')
        return redirect(url_for('settings'))

    monitoring_status = get_monitoring_status(user_id)
    return render_template('settings.html', settings=user_settings,
                           monitoring_status=monitoring_status,
                           change_log=get_user_change_log(user_id))


@app.route('/admin/users')
@login_required
def admin_users():
    user_id = session['user_id']
    users = query_db('SELECT id, name, company, email, role, created_at FROM users ORDER BY id')
    return render_template('admin_users.html', users=users, current_user={'id': user_id})


# =============================================================================
# AUTOMATION
# =============================================================================

@app.route('/automation')
@login_required
def automation():
    user_id = session['user_id']
    auto_settings = get_automation_settings(user_id)
    pending = get_pending_automation_actions(user_id)
    history = get_automation_history(user_id)
    return render_template('automation.html',
                           auto_settings=auto_settings,
                           pending=pending,
                           history=history,
                           modes=AUTOMATION_MODES)


@app.route('/automation/mode', methods=['POST'])
@automation_admin_required
def automation_mode():
    user_id = session['user_id']
    mode = request.form.get('mode', 'disabled')
    set_automation_mode(user_id, mode)
    add_log(user_id, 'automation_mode', f'Automation mode set to {mode}', request.remote_addr)
    flash(f'Automation mode set to {mode}.', 'success')
    return redirect(url_for('automation'))


@app.route('/automation/approve/<int:action_id>', methods=['POST'])
@automation_admin_required
def automation_approve(action_id):
    user_id = session['user_id']
    action = approve_automation_action(action_id, user_id)
    if action:
        execute_automation_action(action_id, user_id)
        add_log(user_id, 'automation_approve',
                f'Approved and executed action #{action_id}: {action["description"]}',
                request.remote_addr)
        flash('Action approved and executed.', 'success')
    else:
        flash('Action not found or not pending.', 'danger')
    return redirect(url_for('automation'))


@app.route('/automation/reject/<int:action_id>', methods=['POST'])
@automation_admin_required
def automation_reject(action_id):
    user_id = session['user_id']
    if reject_automation_action(action_id, user_id):
        add_log(user_id, 'automation_reject', f'Rejected action #{action_id}', request.remote_addr)
        flash('Action rejected.', 'success')
    else:
        flash('Action not found or not pending.', 'danger')
    return redirect(url_for('automation'))
@app.route('/automation/pause', methods=['POST'])
@automation_admin_required
def automation_pause():
    user_id = session['user_id']
    set_automation_enabled(user_id, False)
    add_log(user_id, 'automation_pause', 'Automation paused', request.remote_addr)
    flash('Automation paused. No new actions will be proposed or executed.', 'success')
    return redirect(url_for('automation'))


@app.route('/automation/resume', methods=['POST'])
@automation_admin_required
def automation_resume():
    user_id = session['user_id']
    settings = get_automation_settings(user_id)
    if not settings or settings['automation_mode'] == 'disabled':
        flash('Automation is disabled. Choose a mode before resuming.', 'warning')
        return redirect(url_for('automation'))
    set_automation_enabled(user_id, True)
    add_log(user_id, 'automation_resume', 'Automation resumed', request.remote_addr)
    flash('Automation resumed.', 'success')
    return redirect(url_for('automation'))


@app.route('/automation/analyze', methods=['POST'])
@automation_admin_required
def automation_analyze():
    user_id = session['user_id']
    settings = get_automation_settings(user_id)
    mode = settings['automation_mode'] if settings else 'disabled'
    enabled = settings['automation_enabled'] if settings and 'automation_enabled' in settings.keys() else 0
    if mode == 'disabled' or not enabled:
        flash('Automation is paused or disabled. Resume it before analyzing.', 'warning')
        return redirect(url_for('automation'))
    created = analyze_and_propose_actions(user_id)
    add_log(user_id, 'automation_analyze',
            f'Analyzed findings: {len(created)} action(s) proposed (mode {mode})',
            request.remote_addr)
    flash(f'Analysis complete: {len(created)} action(s) proposed.', 'success')
    return redirect(url_for('automation'))


# =============================================================================
# SECURITY AUDITOR
# =============================================================================

@app.route('/security')
@login_required
def security():
    user_id = session['user_id']
    devices = get_user_devices(user_id)
    findings = get_security_findings(user_id)
    return render_template('security.html', devices=devices, findings=findings)


@app.route('/security/audit', methods=['POST'])
@login_required
def security_audit():
    user_id = session['user_id']
    device_id = request.form.get('device_id', '').strip()
    device_id = int(device_id) if device_id.isdigit() else None

    if device_id:
        devices = [d for d in get_user_devices(user_id) if d['id'] == device_id]
    else:
        devices = get_user_devices(user_id)

    total_findings = 0
    for device in devices:
        config = get_device_config(device['id'], user_id)
        if not config:
            continue
        findings = security_auditor.analyze_config(config['config_text'], device['vendor'])
        if findings:
            save_security_findings(user_id, findings, device_id=device['id'],
                                   network_id=device['network_id'])
            total_findings += len(findings)

    add_log(user_id, 'security_audit',
            f'Security audit completed: {total_findings} finding(s)', request.remote_addr)
    flash(f'Audit complete: {total_findings} finding(s) detected.', 'success')
    return redirect(url_for('security'))


@app.route('/security/review/<int:finding_id>', methods=['POST'])
@login_required
def security_review(finding_id):
    user_id = session['user_id']
    review_status = request.form.get('review_status', 'reviewed')
    if review_security_finding(finding_id, user_id, review_status):
        add_log(user_id, 'security_review',
                f'Finding #{finding_id} marked as {review_status}', request.remote_addr)
        flash('Finding reviewed.', 'success')
    else:
        flash('Finding not found.', 'danger')
    return redirect(url_for('security'))


@app.route('/security/preview/<int:finding_id>')
@login_required
def security_preview(finding_id):
    user_id = session['user_id']
    finding = get_security_finding(finding_id, user_id)
    if not finding:
        flash('Finding not found.', 'danger')
        return redirect(url_for('security'))
    device = None
    config = None
    if finding['device_id']:
        device = get_device_by_id(finding['device_id'], user_id)
        if device:
            config = get_device_config(finding['device_id'], user_id)
    preview = {'applied_count': 0, 'diff': [], 'before': '', 'after': ''}
    if config:
        preview = build_remediation_preview(
            config['config_text'],
            vendor=(device['vendor'] if device else finding.get('vendor')) or 'auto',
        )
    return render_template('security_preview.html', finding=finding, device=device, config=config, preview=preview)


@app.route('/security/apply/<int:finding_id>', methods=['POST'])
@login_required
def security_apply(finding_id):
    user_id = session['user_id']
    finding = get_security_finding(finding_id, user_id)
    if not finding:
        flash('Finding not found.', 'danger')
        return redirect(url_for('security'))
    if not finding['device_id']:
        flash('No automatic correction available for this finding.', 'warning')
        return redirect(url_for('security'))
    device = get_device_by_id(finding['device_id'], user_id)
    config = get_device_config(finding['device_id'], user_id) if device else None
    if not config:
        flash('No automatic correction available for this finding.', 'warning')
        return redirect(url_for('security'))
    preview = build_remediation_preview(
        config['config_text'],
        vendor=(device['vendor'] if device else finding.get('vendor')) or 'auto',
        only_line=finding.get('line_number'),
    )
    if not preview['applied_count']:
        flash('No automatic correction available for this finding.', 'warning')
        return redirect(url_for('security'))
    # Snapshot the original configuration before applying anything.
    save_snapshot(
        user_id,
        f'Pre-remediation for finding #{finding_id}',
        config['config_text'],
        device_name=device['name'] if device else None,
        snapshot_type='pre_remediation',
    )
    save_device_config(
        finding['device_id'], user_id, preview['after'],
        source='security_remediation',
    )
    review_security_finding(finding_id, user_id, 'reviewed')
    add_log(user_id, 'security_apply',
            f'Applied remediation for finding #{finding_id} ({finding["rule_id"]})',
            request.remote_addr)
    flash('Remediation applied and finding marked as reviewed.', 'success')
    return redirect(url_for('security'))


# =============================================================================
# MONITORING
# =============================================================================

@app.route('/monitoring')
@login_required
def monitoring():
    user_id = session['user_id']
    status = get_monitoring_status(user_id)
    events = get_monitoring_events(user_id)
    user_settings = get_user_settings(user_id)
    networks = get_user_networks(user_id)
    selected_network_id = request.args.get('network_id', type=int)
    if selected_network_id and not get_network_by_id(selected_network_id, user_id):
        selected_network_id = None
    if not selected_network_id and networks:
        selected_network_id = networks[0]['id']
    internal_state = None
    continuous_status = {
        'running': False,
        'interval': 30,
        'collection_count': 0,
        'last_collected_at': None,
        'last_error': None,
    }
    if selected_network_id:
        monitor = _get_monitor(user_id, selected_network_id)
        internal_state = monitor.collect_state()
        continuous_status = monitor.get_status()
    return render_template('monitoring.html', status=status, events=events,
                           settings=user_settings,
                           continuous_status=continuous_status,
                           internal_state=internal_state,
                           monitoring_limitations=(
                               'Internal monitoring only: state comes from your saved '
                               'configurations and the latest internal simulation run. '
                               'It never contacts real devices.'
                           ),
                           networks=networks, selected_network_id=selected_network_id)


@app.route('/monitoring/state/<int:network_id>')
@login_required
def monitoring_state(network_id):
    user_id = session['user_id']
    if not get_network_by_id(network_id, user_id):
        abort(403)
    monitor = _get_monitor(user_id, network_id)
    return jsonify(monitor.collect_state())


@app.route('/monitoring/event/<int:event_id>/ack', methods=['POST'])
@login_required
def monitoring_ack(event_id):
    user_id = session['user_id']
    acknowledge_monitoring_event(event_id, user_id)
    flash('Event acknowledged.', 'success')
    return redirect(url_for('monitoring'))


@app.route('/monitoring/collect', methods=['POST'])
@login_required
def monitoring_collect():
    """Manual packet capture (optional tshark/suricata tooling)."""
    user_id = session['user_id']
    interface = request.form.get('interface', '').strip()
    network_id = request.form.get('network_id', type=int)
    if not interface:
        flash('Specify an interface to capture on.', 'warning')
        return redirect(url_for('monitoring', network_id=network_id) if network_id else url_for('monitoring'))
    if not monitoring_module.tshark_available():
        flash('TShark is not installed; manual packet capture is unavailable on this system.', 'danger')
        return redirect(url_for('monitoring', network_id=network_id) if network_id else url_for('monitoring'))
    import subprocess
    captured = 0
    try:
        completed = subprocess.run(
            [
                monitoring_module.tshark_path(), '-i', interface, '-c', '20',
                '-T', 'fields', '-e', 'frame.time_epoch', '-e', 'ip.src',
                '-e', 'ip.dst', '-e', '_ws.col.Protocol',
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except Exception as exc:
        flash(f'Packet capture failed: {exc}', 'danger')
        return redirect(url_for('monitoring', network_id=network_id) if network_id else url_for('monitoring'))
    for line in (completed.stdout or '').splitlines():
        event = monitoring_module.parse_tshark_line(line)
        stored = monitoring_module.normalize_event(event) if event else None
        if stored:
            store_monitoring_event(
                user_id, 'tshark', stored['timestamp'],
                severity=stored['severity'], src_ip=stored['src_ip'],
                dst_ip=stored['dst_ip'], evidence=stored['evidence'],
            )
            captured += 1
    flash(f'Packet capture complete: {captured} event(s) stored.', 'success')
    return redirect(url_for('monitoring', network_id=network_id) if network_id else url_for('monitoring'))


def _owned_network_or_none(network_id, user_id):
    if not network_id:
        return None
    return get_network_by_id(network_id, user_id)


@app.route('/monitoring/continuous/start', methods=['POST'])
@login_required
def monitoring_continuous_start():
    user_id = session['user_id']
    network_id = request.form.get('network_id', type=int)
    if not _owned_network_or_none(network_id, user_id):
        flash('Network not found or access denied.', 'danger')
        return redirect(url_for('monitoring'))
    try:
        interval = int(request.form.get('interval') or 30)
    except (TypeError, ValueError):
        interval = 30
    interval = max(10, interval)
    monitor = _get_monitor(user_id, network_id)
    started, message = monitor.start_continuous(interval=interval)
    if started:
        flash('Continuous monitoring started.', 'success')
    else:
        flash(message, 'warning')
    return redirect(url_for('monitoring', network_id=network_id))


@app.route('/monitoring/continuous/stop', methods=['POST'])
@login_required
def monitoring_continuous_stop():
    user_id = session['user_id']
    network_id = request.form.get('network_id', type=int)
    if not _owned_network_or_none(network_id, user_id):
        flash('Network not found or access denied.', 'danger')
        return redirect(url_for('monitoring'))
    monitor = _get_monitor(user_id, network_id)
    stopped, message = monitor.stop_continuous()
    if stopped:
        flash('Continuous monitoring stopped.', 'success')
    else:
        flash(message, 'warning')
    return redirect(url_for('monitoring', network_id=network_id))


@app.route('/monitoring/continuous/restart', methods=['POST'])
@login_required
def monitoring_continuous_restart():
    user_id = session['user_id']
    network_id = request.form.get('network_id', type=int)
    if not _owned_network_or_none(network_id, user_id):
        flash('Network not found or access denied.', 'danger')
        return redirect(url_for('monitoring'))
    try:
        interval = int(request.form.get('interval') or 30)
    except (TypeError, ValueError):
        interval = 30
    interval = max(10, interval)
    monitor = _get_monitor(user_id, network_id)
    if monitor.is_running():
        monitor.stop_continuous()
    monitor.start_continuous(interval=interval)
    flash('Continuous monitoring started.', 'success')
    return redirect(url_for('monitoring', network_id=network_id))


@app.route('/onboarding/reopen', methods=['POST'])
@login_required
def onboarding_reopen():
    user_id = session['user_id']
    set_onboarding_dismissed(user_id, False)
    flash('Onboarding guide reopened. It will show on your Dashboard.', 'success')
    return redirect(url_for('settings'))


@app.route('/onboarding/dismiss', methods=['POST'])
@login_required
def onboarding_dismiss():
    user_id = session['user_id']
    set_onboarding_dismissed(user_id, True)
    return redirect(url_for('dashboard'))


# =============================================================================
# API: Validate config (AJAX)
# =============================================================================

@app.route('/api/validate', methods=['POST'])
@login_required
def api_validate():
    """AJAX endpoint for real-time config validation."""
    data = request.get_json()
    config_text = data.get('config', '')
    vendor = data.get('vendor', 'auto')
    result = parse_network_config(config_text, vendor=vendor)
    return jsonify(result)


# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        with app.app_context():
            init_db()
            print("Database initialized.")

    start_backup_worker()
    app.run(debug=os.environ.get('FLASK_DEBUG', 'False').lower() == 'true', host='127.0.0.1', port=5000, use_reloader=False)


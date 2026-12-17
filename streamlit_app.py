"""Streamlit front end for Network Sentinel.

The Flask app and this Streamlit app share ``network_core`` and the same SQLite
database. Everything here works on the internal network model: no external lab
platform or IP address management service is used or required.
"""
import os
from datetime import datetime, timedelta

import streamlit as st
from werkzeug.security import generate_password_hash, check_password_hash
from network_core import (
    DATABASE,
    init_db,
    pending_schema_migrations,
    migration_instructions,
    get_user_by_email,
    create_user,
    query_db,
    parse_network_config,
    summarize_config_risk,
    build_fix_review,
    build_config_diff,
    analyze_config_devices,
    save_snapshot,
    add_log,
    get_backup_interval,
    ensure_default_settings,
    get_user_settings,
    update_user_settings,
    get_user_snapshots,
    get_user_logs,
    save_user_config,
    get_last_config,
    create_network,
    get_user_networks,
    create_device,
    get_user_devices,
    get_network_devices,
    get_unassigned_devices,
    get_device_by_id,
    delete_device,
    save_device_config,
    get_device_config,
    get_device_config_versions,
    add_link,
    get_user_links,
    get_network_links,
    delete_link,
    run_network_simulation,
    get_latest_simulation,
    save_network_snapshot,
    get_user_network_snapshots,
    restore_network_snapshot,
    delete_network_snapshot,
    create_alert,
    get_user_alerts,
    resolve_alert,
)

if not os.path.exists(DATABASE):
    init_db()

st.set_page_config(page_title='Network Sentinel', layout='wide', page_icon='🛡️')

VENDOR_ICON = {'cisco': '🔵', 'juniper': '🟢', 'huawei': '🔴'}

if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.user_id = None
    st.session_state.username = ''
    st.session_state.company = ''


USER_SESSION_KEYS = ('last_config', 'config_review', 'reviewed_config', 'reviewed_vendor')


def _clear_user_session_state():
    """Forget everything that belongs to the signed-in user."""
    for key in USER_SESSION_KEYS:
        st.session_state.pop(key, None)


def login_user(user):
    _clear_user_session_state()
    st.session_state.logged_in = True
    st.session_state.user_id = user['id']
    st.session_state.username = user['name']
    st.session_state.company = user['company']


def logout_user():
    _clear_user_session_state()
    st.session_state.logged_in = False
    st.session_state.user_id = None
    st.session_state.username = ''
    st.session_state.company = ''
    st.rerun()


def maybe_auto_backup(user_id):
    ensure_default_settings(user_id)
    interval = get_backup_interval(user_id)
    latest = query_db(
        'SELECT created_at FROM snapshots WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
        (user_id,), one=True,
    )
    config = get_last_config(user_id)
    if not config:
        return
    last_time = datetime.fromisoformat(latest['created_at']) if latest else None
    if last_time is None or last_time + timedelta(minutes=interval) <= datetime.now():
        save_snapshot(user_id, f'Auto backup {datetime.now().strftime("%Y-%m-%d %H:%M")}',
                      config['config_text'], snapshot_type='auto')
        add_log(user_id, 'auto_backup', 'Automatic snapshot saved')


def load_simulation(network_id, user_id):
    if not network_id:
        return None
    run = get_latest_simulation(network_id, user_id)
    if not run:
        return None
    import json
    try:
        result = json.loads(run['result_data'] or '{}')
    except ValueError:
        return None
    result['run_id'] = run['id']
    result['created_at'] = run['created_at']
    return result


# =============================================================================
# PAGES
# =============================================================================

def show_dashboard():
    st.header('Dashboard')
    user_id = st.session_state.user_id
    networks = get_user_networks(user_id)
    devices = get_user_devices(user_id)
    links = get_user_links(user_id)
    network_snapshots = get_user_network_snapshots(user_id)
    alerts = get_user_alerts(user_id, resolved=0)
    logs = get_user_logs(user_id, limit=5)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric('Networks', len(networks))
    col2.metric('Devices', len(devices))
    col3.metric('Snapshots', len(network_snapshots))
    col4.metric('Active Alerts', len(alerts))

    st.subheader('Networks')
    if networks:
        for network in networks:
            st.markdown(
                f"🕸️ **{network['name']}** — {network['device_count']} device(s), "
                f"{network['link_count']} link(s), status **{network['status']}**"
            )
        st.caption(f'{len(links)} saved topology connection(s) in total.')
    elif devices:
        st.info('Devices exist but no network has been created yet.')
    else:
        st.info('No networks yet. Analyze a configuration to create one.')

    col1, col2, col3 = st.columns(3)
    col1.success('Simulation: internal')
    col2.warning(f'Alerts: {len(alerts)}')
    last_snapshot = network_snapshots[0]['created_at'][:16] if network_snapshots else 'None'
    col3.info(f'Last Snapshot: {last_snapshot}')

    st.subheader('Recent Activity')
    for log in logs:
        st.write(f"**{log['action']}** — {log['details']} — {log['created_at'][:16]}")


def _show_config_review(user_id, review):
    """Show risk, fix review, diff and the change snapshot of a review."""
    result = review['result']
    risk = review['risk']

    summary = f"Risk: {risk['label']} ({risk['score']}/100) - {risk['message']}"
    if risk['state'] == 'blocked':
        st.error(summary)
    elif risk['state'] == 'warning':
        st.warning(summary)
    else:
        st.success(summary)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric('Lines', risk['total_lines'])
    col2.metric('Accepted lines', risk['accepted_lines'])
    col3.metric('Errors', risk['error_count'])
    col4.metric('Warnings', risk['warning_count'])
    st.caption(f"Detected vendor: {result['vendor'].upper()}")

    with st.expander('Line-by-line validation', expanded=bool(risk['error_count'])):
        for line in result['line_details']:
            if line['errors']:
                st.error(f"Line {line['num']}: `{line['line']}` - {', '.join(line['errors'])}")
            elif line['warnings']:
                st.warning(f"Line {line['num']}: `{line['line']}` - {', '.join(line['warnings'])}")
            else:
                st.success(f"Line {line['num']}: `{line['line']}`")

    with st.expander('Suggested fixes and why they matter', expanded=bool(review['fixes'])):
        if not review['fixes']:
            st.caption('No line needs a fix.')
        for item in review['fixes']:
            st.markdown(f"**Line {item['line_number']}** - {item['issue']}")
            st.caption(item['why_it_matters'])
            st.code(f"- {item['original_line']}\n+ {item['suggested_line']}")

    with st.expander('Before / after diff', expanded=False):
        changes = [row for row in review['diff'] if row['type'] != 'unchanged']
        if not changes:
            st.caption('The configuration is unchanged after the suggested fixes.')
        else:
            st.caption(
                f'{len(changes)} changed line(s). "-" is before, "+" is after.'
            )
            rendered = []
            for row in changes:
                if row['type'] in ('removed', 'changed'):
                    rendered.append(f"- {row['original']}")
                if row['type'] in ('added', 'changed'):
                    rendered.append(f"+ {row['corrected']}")
            st.code('\n'.join(rendered))

    st.subheader('Final Configuration')
    st.code(result['corrected'] or result['ready'])

    st.subheader('Save a change snapshot')
    st.caption('A snapshot keeps a copy of the reviewed configuration for later.')
    with st.form('change_snapshot'):
        snapshot_name = st.text_input(
            'Snapshot name',
            value='Change snapshot ' + datetime.now().strftime('%Y-%m-%d %H:%M'),
        )
        save_clicked = st.form_submit_button('Save snapshot')
    if save_clicked:
        device_name = None
        if review['device_id']:
            device = get_device_by_id(review['device_id'], user_id)
            device_name = device['name'] if device else None
        save_snapshot(
            user_id,
            snapshot_name.strip() or 'Change snapshot ' + datetime.now().strftime('%Y-%m-%d %H:%M'),
            (result['corrected'] or result['ready']).strip() or review['raw'].strip(),
            device_name=device_name,
            snapshot_type='change',
        )
        add_log(user_id, 'change_snapshot', f'Saved change snapshot: {snapshot_name}')
        st.success('Change snapshot saved. Open the Snapshots page to restore it.')

    st.divider()
    show_create_panel(user_id, result['corrected'] or result['ready'], result['vendor'])


def show_configuration():
    st.header('Configuration Input')
    user_id = st.session_state.user_id

    devices = get_user_devices(user_id)
    device_options = {
        f"{device['name']} ({device['vendor']})": device['id'] for device in devices
    }

    vendor = st.selectbox(
        'Vendor', ['auto', 'cisco', 'juniper', 'huawei'],
        format_func=lambda x: {
            'auto': 'Auto-detect', 'cisco': 'Cisco IOS',
            'juniper': 'Juniper JunOS', 'huawei': 'Huawei VRP',
        }[x],
    )
    target_label = st.selectbox(
        'Check this configuration for',
        ['General change check'] + list(device_options),
        help='Pick a saved device to use its vendor and attach alerts to it.',
    )
    target_device_id = device_options.get(target_label)
    if target_device_id is not None:
        target = get_device_by_id(target_device_id, user_id)
        if target and vendor == 'auto':
            vendor = target['vendor']
            st.caption(f"Using the vendor saved for {target['name']}: {vendor}")

    raw_config = st.text_area('Enter network commands...', height=280,
                              value=st.session_state.get('last_config', ''))

    if st.button('Validate & Analyze', type='primary'):
        if not raw_config.strip():
            st.warning('Paste a configuration first.')
        else:
            result = parse_network_config(raw_config, vendor=vendor)
            risk = summarize_config_risk(result)
            save_user_config(user_id, raw_config)
            st.session_state.last_config = raw_config
            st.session_state.config_review = {
                'raw': raw_config,
                'result': result,
                'risk': risk,
                'fixes': build_fix_review(result),
                'diff': build_config_diff(raw_config, result['corrected']),
                'device_id': target_device_id,
            }
            add_log(
                user_id,
                'configuration',
                f"Validated {result['total_lines']} commands "
                f"(Vendor: {result['vendor']}, Risk: {risk['label']} {risk['score']}/100)",
            )
            if risk['state'] == 'blocked':
                create_alert(
                    user_id, target_device_id, 'config_blocked', 'error',
                    f"{risk['error_count']} blocking error(s) found in last configuration check",
                )
            elif risk['state'] == 'warning':
                create_alert(
                    user_id, target_device_id, 'config_warning', 'warning',
                    f"{risk['warning_count']} warning(s) found in last configuration check",
                )

    review = st.session_state.get('config_review')
    if review:
        _show_config_review(user_id, review)

    last = get_last_config(user_id)
    if last and not st.session_state.get('last_config'):
        st.session_state.last_config = last['config_text']


def show_create_panel(user_id, config_text, vendor):
    """Let the user explicitly confirm a network or device creation."""
    st.subheader('Create Network or Device')
    st.caption('Nothing is saved until you submit one of these forms.')

    blocks = analyze_config_devices(config_text, vendor=vendor)
    if blocks:
        st.markdown(f'**Detected device blocks ({len(blocks)})**')
        st.table([
            {
                'Suggested name': block['name'],
                'Vendor': block['vendor'],
                'Type': block['device_type'],
                'Found by': {'marker': 'Device marker', 'hostname': 'Hostname line'}.get(
                    block['identified_by'], 'No hostname found'),
                'Lines': block['line_count'],
                'Review': 'Please confirm' if block['needs_review'] else 'Clear',
            }
            for block in blocks
        ])

    networks = get_user_networks(user_id)
    network_options = {network['name']: network['id'] for network in networks}

    col1, col2 = st.columns(2)

    with col1:
        st.markdown('**Create Network**')
        with st.form('st_create_network'):
            network_name = st.text_input('Network name', placeholder='e.g., Branch Office')
            description = st.text_input('Description (optional)')
            device_name = st.text_input('First device name (optional)',
                                        value=blocks[0]['name'] if blocks else '')
            device_type = st.selectbox('Device type',
                                       ['router', 'switch', 'firewall', 'server', 'ap'])
            device_vendor = st.selectbox('Vendor', ['cisco', 'juniper', 'huawei'])
            management_ip = st.text_input('Management IP (optional)')
            create_network_submit = st.form_submit_button('Create Network', type='primary')
        if create_network_submit:
            try:
                network_id = create_network(user_id, network_name, description)
                if device_name.strip():
                    create_device(
                        user_id, device_name.strip(), device_type=device_type,
                        vendor=device_vendor, ip_address=management_ip or None,
                        network_id=network_id, config_text=config_text, source='configuration',
                    )
            except ValueError as exc:
                st.error(str(exc))
            else:
                add_log(user_id, 'create_network', f'Created network: {network_name}')
                st.success(f'Network "{network_name}" saved.')
                st.rerun()

    with col2:
        st.markdown('**Create Device**')
        with st.form('st_create_device'):
            new_device_name = st.text_input('Device name',
                                            value=blocks[0]['name'] if blocks else '')
            new_device_type = st.selectbox('Device type ',
                                           ['router', 'switch', 'firewall', 'server', 'ap'])
            new_device_vendor = st.selectbox('Vendor ', ['cisco', 'juniper', 'huawei'])
            new_device_ip = st.text_input('Management IP ')
            network_choice = st.selectbox(
                'Network', ['(no network)'] + list(network_options),
                help='Standalone devices can be attached to a network later.',
            )
            create_device_submit = st.form_submit_button('Create Device', type='primary')
        if create_device_submit:
            try:
                device_id = create_device(
                    user_id, new_device_name.strip(), device_type=new_device_type,
                    vendor=new_device_vendor, ip_address=new_device_ip or None,
                    network_id=network_options.get(network_choice),
                    config_text=config_text, source='configuration',
                )
            except ValueError as exc:
                st.error(str(exc))
            else:
                add_log(user_id, 'create_device', f'Created device: {new_device_name}')
                st.success(f'Device "{new_device_name}" saved (id {device_id}).')
                st.rerun()

    if len(blocks) > 1:
        with st.expander('Create a network with all detected devices'):
            with st.form('st_create_network_devices'):
                multi_name = st.text_input('Network name ', placeholder='e.g., Campus Core')
                multi_description = st.text_input('Description ')
                multi_submit = st.form_submit_button('Create Network + Devices', type='primary')
            if multi_submit:
                try:
                    network_id = create_network(user_id, multi_name, multi_description)
                    for block in blocks:
                        create_device(
                            user_id, block['name'], device_type=block['device_type'],
                            vendor=block['vendor'], network_id=network_id,
                            config_text=block['config_text'], source='configuration',
                        )
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    add_log(user_id, 'create_network',
                            f'Created network {multi_name} with {len(blocks)} device(s)')
                    st.success(f'Network "{multi_name}" saved with {len(blocks)} device(s).')
                    st.rerun()

    devices = get_user_devices(user_id)
    if devices and config_text.strip():
        with st.expander('Save this configuration to an existing device'):
            with st.form('st_save_config'):
                target = st.selectbox(
                    'Device', list(range(len(devices))),
                    format_func=lambda i: (
                        f"{devices[i]['name']}"
                        f" ({devices[i]['network_name'] or 'standalone'})"
                    ),
                )
                save_submit = st.form_submit_button('Save Configuration')
            if save_submit:
                try:
                    version = save_device_config(
                        devices[target]['id'], user_id, config_text, source='configuration'
                    )
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    add_log(user_id, 'save_device_config',
                            f"Saved configuration version {version} for {devices[target]['name']}")
                    st.success(f"Configuration saved as version {version}.")


def show_devices():
    st.header('Devices')
    user_id = st.session_state.user_id
    devices = get_user_devices(user_id)
    networks = get_user_networks(user_id)
    network_options = {network['name']: network['id'] for network in networks}

    with st.expander('Add New Device'):
        with st.form('st_add_device'):
            name = st.text_input('Device Name')
            device_type = st.selectbox('Device Type ', ['router', 'switch', 'firewall', 'server', 'ap'])
            vendor = st.selectbox('Vendor ', ['cisco', 'juniper', 'huawei'])
            ip_address = st.text_input('Management IP (optional) ')
            network_choice = st.selectbox(
                'Network ', ['(no network)'] + list(network_options)
            )
            config_text = st.text_area('Configuration (optional)', height=160)
            submitted = st.form_submit_button('Add Device', type='primary')
        if submitted:
            try:
                create_device(
                    user_id, name.strip(), device_type=device_type, vendor=vendor,
                    ip_address=ip_address or None, network_id=network_options.get(network_choice),
                    config_text=config_text or None, source='manual',
                )
            except ValueError as exc:
                st.error(str(exc))
            else:
                add_log(user_id, 'add_device', f'Added device: {name} ({vendor} {device_type})')
                st.success(f'Device "{name}" added!')
                st.rerun()

    if not devices:
        st.info('No devices yet.')
        return

    for dev in devices:
        icon = VENDOR_ICON.get(dev['vendor'], '⚪')
        network_label = dev['network_name'] or 'standalone'
        header = (f"{icon} {dev['name']} — {dev['vendor'].title()} {dev['device_type'].title()}"
                  f" — {network_label} — {dev['status']}")
        with st.expander(header):
            config = get_device_config(dev['id'], user_id)
            st.write(f"IP: {dev['ip_address'] or 'N/A'} | Network: {network_label}")
            if config:
                st.markdown(f"**Complete configuration (version {config['version']})**")
                st.code(config['config_text'])
            else:
                st.info('No configuration saved for this device yet.')

            versions = get_device_config_versions(dev['id'], user_id, limit=5)
            if len(versions) > 1:
                st.caption('Previous versions: ' + ', '.join(
                    f"v{version['version']} ({version['created_at'][:16]})" for version in versions[1:]
                ))

            if st.button('Delete device', key=f"st_del_{dev['id']}"):
                delete_device(dev['id'], user_id)
                add_log(user_id, 'delete_device', f"Deleted device: {dev['name']}")
                st.rerun()


def show_topology():
    st.header('Topology')
    user_id = st.session_state.user_id
    networks = get_user_networks(user_id)

    if not networks:
        st.info('No networks yet. Create one from the Configuration page.')
        unassigned = get_unassigned_devices(user_id)
        if unassigned:
            st.caption('Standalone devices: ' + ', '.join(dev['name'] for dev in unassigned))
        return

    network_labels = {network['name']: network['id'] for network in networks}
    selected_label = st.selectbox('Network', list(network_labels))
    network_id = network_labels[selected_label]

    devices = get_network_devices(network_id, user_id)
    links = get_network_links(network_id, user_id)
    network = next(item for item in networks if item['id'] == network_id)

    st.markdown(f"**{network['name']}** — {network['description'] or 'No description'}")
    if devices:
        for dev in devices:
            icon = VENDOR_ICON.get(dev['vendor'], '⚪')
            st.markdown(
                f"{icon} **{dev['name']}** — {dev['device_type']} — "
                f"{dev['ip_address'] or 'no IP'} — {dev['status']}"
            )
    else:
        st.info('No devices in this network yet.')

    col1, col2 = st.columns(2)
    if col1.button('Run Simulation', type='primary', disabled=not devices):
        result = run_network_simulation(network_id, user_id)
        summary = result['summary']
        add_log(user_id, 'simulate_network',
                f"Simulated network #{network_id}: {summary['pairs_reachable']}/"
                f"{summary['pairs_tested']} reachable")
        st.rerun()
    with col2.form('st_snapshot_form'):
        snapshot_name = st.text_input('Snapshot name (optional)')
        if st.form_submit_button('Save Snapshot'):
            snapshot_id = save_network_snapshot(network_id, user_id, snapshot_name)
            add_log(user_id, 'network_snapshot', f'Saved network snapshot #{snapshot_id}')
            st.success('Snapshot saved. Restore it from the Snapshots page.')

    simulation = load_simulation(network_id, user_id)
    if simulation:
        st.subheader('Internal Simulation')
        st.caption(f"Last run {simulation.get('created_at', '')}")
        summary = simulation['summary']
        col1, col2, col3, col4 = st.columns(4)
        col1.metric('Devices', summary['device_count'])
        col2.metric('Links up', f"{summary['links_up']}/{summary['link_count']}")
        col3.metric('Pairs reachable', f"{summary['pairs_reachable']}/{summary['pairs_tested']}")
        col4.metric('Errors', summary['errors'])
        if summary.get('pairs_unknown'):
            st.caption(f"{summary['pairs_unknown']} pair(s) could not be tested and are "
                       'reported as not simulated.')

        if simulation.get('findings'):
            st.markdown('**Findings**')
            for finding in simulation['findings']:
                text = f"{finding['severity'].upper()}: {finding['message']}"
                if finding['severity'] == 'error':
                    st.error(text)
                elif finding['severity'] == 'warning':
                    st.warning(text)
                else:
                    st.info(text)
        else:
            st.success('No findings. The simulation did not detect any problem.')

        if simulation.get('unsupported_features'):
            st.markdown('**Not simulated**')
            st.caption('These commands are outside the internal engine and were not evaluated.')
            st.table(simulation['unsupported_features'])

        if simulation.get('reachability'):
            st.markdown('**Reachability**')
            st.table([
                {
                    'Source': entry['source'],
                    'Target': entry['target'],
                    'Result': {
                        'reachable': 'reachable',
                        'unreachable': 'unreachable',
                        'unknown': 'not simulated',
                    }.get(
                        entry.get('status'),
                        'reachable' if entry['reachable'] else 'unreachable',
                    ),
                    'Details': entry['reason'] or (' via ' + ' -> '.join(entry['hops'])),
                }
                for entry in simulation['reachability']
            ])
        st.caption("The engine is a learning model, not a full Cisco, Huawei or Juniper OS.")
    else:
        st.info('No simulation has been run for this network yet.')

    st.subheader('Links')
    if links:
        st.table([
            {
                'Source': link['source_name'],
                'Interface': link['source_interface'] or '-',
                'Target': link['target_name'],
                'Target interface': link['target_interface'] or '-',
                'Status': link['link_status'],
            }
            for link in links
        ])
        to_delete = st.selectbox(
            'Remove a link', list(range(len(links))),
            format_func=lambda i: (
                f"{links[i]['source_name']} ↔ {links[i]['target_name']}"
            ),
        )
        if st.button('Delete selected link'):
            if delete_link(links[to_delete]['id'], user_id):
                add_log(user_id, 'delete_link', f"Deleted link #{links[to_delete]['id']}")
                st.success('Link deleted.')
                st.rerun()
            else:
                st.error('Link not found.')
    else:
        st.info('No links in this network yet.')

    if len(devices) >= 2:
        with st.expander('Add Link'):
            device_labels = {f"{dev['name']}": dev['id'] for dev in devices}
            with st.form('st_add_link'):
                source_label = st.selectbox('Source device', list(device_labels))
                target_label = st.selectbox('Target device', list(device_labels))
                source_interface = st.text_input('Source interface (optional)')
                target_interface = st.text_input('Target interface (optional)')
                add_submit = st.form_submit_button('Add Link')
            if add_submit:
                try:
                    add_link(
                        user_id, device_labels[source_label], device_labels[target_label],
                        source_interface, target_interface, network_id,
                    )
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    add_log(user_id, 'add_link', f'Linked {source_label} to {target_label}')
                    st.success('Link added.')
                    st.rerun()

    unassigned = get_unassigned_devices(user_id)
    if unassigned:
        st.caption('Standalone devices (not in any network): ' +
                   ', '.join(dev['name'] for dev in unassigned))


def show_snapshots():
    st.header('Snapshots')
    user_id = st.session_state.user_id
    network_snapshots = get_user_network_snapshots(user_id)

    st.subheader('Network Snapshots')
    if network_snapshots:
        for snapshot in network_snapshots:
            label = f"{snapshot['name']} — {snapshot['network_name']} — {snapshot['created_at'][:16]}"
            with st.expander(label):
                try:
                    import json
                    payload = json.loads(snapshot['snapshot_data'] or '{}')
                except ValueError:
                    payload = {}
                devices = payload.get('devices') or []
                links = payload.get('links') or []
                st.write(f"Devices: {len(devices)} | Links: {len(links)}")
                if devices:
                    st.table([
                        {
                            'Device': device['name'],
                            'Type': device['device_type'],
                            'Vendor': device['vendor'],
                            'IP': device['ip_address'] or 'N/A',
                        }
                        for device in devices
                    ])
                col1, col2 = st.columns(2)
                if col1.button('Rollback', key=f"st_restore_net_{snapshot['id']}"):
                    try:
                        result = restore_network_snapshot(snapshot['id'], user_id)
                    except ValueError as exc:
                        st.error(str(exc))
                    else:
                        add_log(user_id, 'restore_network_snapshot',
                                f"Restored network {result['network_name']}")
                        st.success(
                            f"Restored {result['device_count']} device(s) and "
                            f"{result['link_count']} link(s)."
                        )
                        st.rerun()
                if col2.button('Delete', key=f"st_delete_net_{snapshot['id']}"):
                    delete_network_snapshot(snapshot['id'], user_id)
                    st.rerun()
    else:
        st.info('No network snapshots yet. Create one from the Topology page.')

    st.subheader('Configuration Backups')
    if st.button('Backup Now'):
        config = get_last_config(user_id)
        if config:
            save_snapshot(user_id, f'Manual backup {datetime.now().strftime("%Y-%m-%d %H:%M")}',
                          config['config_text'], snapshot_type='manual')
            add_log(user_id, 'manual_backup', 'Manual backup saved')
            st.success('Backup saved!')
            st.rerun()
        else:
            st.warning('No configuration to backup.')

    snapshots = get_user_snapshots(user_id)
    if snapshots:
        for snap in snapshots:
            snap_type = '🔄 Auto' if snap['snapshot_type'] == 'auto' else '💾 Manual'
            with st.expander(f"{snap_type} — {snap['name']} — {snap['created_at'][:16]}"):
                st.code(snap['config_text'])
                if st.button('Load into editor', key=f"st_restore_{snap['id']}"):
                    save_user_config(user_id, snap['config_text'])
                    add_log(user_id, 'restore_snapshot', f"Restored snapshot: {snap['name']}")
                    st.success('Backup loaded into the Configuration page.')
    else:
        st.info('No configuration backups yet.')


def show_logs():
    st.header('Activity Logs')
    user_id = st.session_state.user_id
    logs = get_user_logs(user_id, limit=200)

    ico = {
        'login': '🔑', 'logout': '🚪', 'register': '📝', 'configuration': '⚙️',
        'add_device': '➕', 'delete_device': '🗑️', 'manual_backup': '💾',
        'auto_backup': '🔄', 'restore_snapshot': '⏪', 'update_settings': '🔧',
        'create_network': '🕸️', 'simulate_network': '🧪', 'network_snapshot': '📸',
        'restore_network_snapshot': '♻️', 'save_device_config': '💾',
        'add_link': '🔗', 'delete_link': '✂️',
    }
    if logs:
        for log in logs:
            st.markdown(
                f"{ico.get(log['action'], '📋')} **{log['action']}** — {log['details']} "
                f"— _{log['created_at'][:16]}_"
            )
    else:
        st.info('No logs yet.')


def show_alerts():
    st.header('Alerts')
    user_id = st.session_state.user_id
    alerts = get_user_alerts(user_id)

    if not alerts:
        st.success('No alerts. System is running smoothly!')
        return

    for alert in alerts:
        icon = {'error': '🔴', 'warning': '🟡', 'info': '🔵'}.get(alert['severity'], '⚪')
        if alert['resolved']:
            st.markdown(f"~~{icon} **{alert['alert_type']}** — {alert['message']}~~ ✅ Resolved")
        else:
            col1, col2 = st.columns([4, 1])
            col1.markdown(
                f"{icon} **{alert['alert_type']}** — {alert['message']} "
                f"— _{alert['created_at'][:16]}_"
            )
            if col2.button('Resolve', key=f"st_resolve_{alert['id']}"):
                resolve_alert(alert['id'], user_id)
                add_log(user_id, 'resolve_alert', f"Resolved alert #{alert['id']}")
                st.rerun()


def show_settings():
    st.header('Settings')
    user_id = st.session_state.user_id
    settings = get_user_settings(user_id)

    st.subheader('Backup Settings')
    new_interval = st.number_input('Auto-Backup Interval (minutes)', min_value=1,
                                   value=settings['backup_minutes'])
    auto_remediate = st.checkbox('Enable Auto-Remediation', value=bool(settings['auto_remediate']))

    if st.button('Save Settings', type='primary'):
        update_user_settings(user_id, backup_minutes=new_interval,
                             auto_remediate=1 if auto_remediate else 0)
        add_log(user_id, 'update_settings', 'Settings updated')
        st.success('Settings saved!')

    st.subheader('Internal Simulation')
    st.write(
        'Simulations run inside Network Sentinel on your saved data. Interfaces, IP addressing, '
        'subnet relationships, link state, VLANs on switch ports, static routes and ACL rules are '
        'evaluated. Unsupported commands are listed instead of being guessed, and the engine never '
        'connects to real equipment.'
    )

    st.subheader('Change Safety')
    st.write(
        'Every network, device, configuration, link and snapshot belongs to one user. Links can '
        'only join devices inside the same network, and snapshot rollbacks run inside a single '
        'transaction so a network is never partially restored.'
    )


def show_app():
    if not st.session_state.logged_in:
        st.title('Network Sentinel')
        st.write('Analyze configurations, build networks and simulate connectivity internally.')
        auth_mode = st.radio('Choose', ['Login', 'Register'])
        if auth_mode == 'Login':
            with st.form('login_form'):
                email = st.text_input('Email')
                password = st.text_input('Password', type='password')
                submitted = st.form_submit_button('Sign In')
            if submitted:
                user = get_user_by_email(email.strip())
                if user and check_password_hash(user['password_hash'], password):
                    login_user(user)
                    add_log(user['id'], 'login', 'User logged in')
                    ensure_default_settings(user['id'])
                    st.rerun()
                else:
                    st.error('Invalid email or password.')
        else:
            with st.form('register_form'):
                name = st.text_input('Full Name')
                company = st.text_input('Company Name')
                email = st.text_input('Email')
                password = st.text_input('Password', type='password')
                submitted = st.form_submit_button('Create Account')
            if submitted:
                if get_user_by_email(email.strip()):
                    st.warning('Email already registered.')
                else:
                    create_user(name.strip(), company.strip(), email.strip(),
                                generate_password_hash(password))
                    st.success('Account created! Please login.')
        return

    pending = pending_schema_migrations()
    if pending:
        st.error('Database upgrade required')
        st.write(
            'The internal simulation tables are missing. Nothing was changed automatically and '
            'your existing data is untouched. Back up network_system.db and run these '
            'commands from the project folder:'
        )
        st.code('\n'.join(migration_instructions()))
        st.caption(f"Still needed: {', '.join(pending)}. Both migrations are additive and "
                   'safe to run more than once.')
        return

    st.sidebar.title(f'Welcome, {st.session_state.username}')
    st.sidebar.write(f'Company: {st.session_state.company}')
    page = st.sidebar.radio(
        'Menu', ['Dashboard', 'Configuration', 'Devices', 'Topology', 'Snapshots',
                 'Logs', 'Alerts', 'Settings'],
    )
    if st.sidebar.button('Logout'):
        logout_user()

    maybe_auto_backup(st.session_state.user_id)

    pages = {
        'Dashboard': show_dashboard,
        'Configuration': show_configuration,
        'Devices': show_devices,
        'Topology': show_topology,
        'Snapshots': show_snapshots,
        'Logs': show_logs,
        'Alerts': show_alerts,
        'Settings': show_settings,
    }
    pages[page]()


if __name__ == '__main__':
    show_app()

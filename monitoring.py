import json
import os
import shutil
import subprocess
from datetime import datetime


def tshark_path():
    return shutil.which('tshark')


def suricata_path():
    return shutil.which('suricata')


def tshark_available():
    return tshark_path() is not None


def suricata_available():
    return suricata_path() is not None


def parse_tshark_line(line):
    parts = [p.strip() for p in (line or '').split(',')]
    if len(parts) < 4:
        return None
    return {
        'source': 'tshark',
        'timestamp': parts[0] if parts[0] else datetime.now().isoformat(),
        'src_ip': parts[1] or None,
        'dst_ip': parts[2] or None,
        'protocol': parts[3] or None,
        'raw': line,
    }


def parse_suricata_eve(record):
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except Exception:
            return None
    if not isinstance(record, dict):
        return None
    event_type = record.get('event_type')
    if not event_type:
        return None
    ts = record.get('timestamp') or datetime.now().isoformat()
    alert = record.get('alert', {}) if isinstance(record.get('alert'), dict) else {}
    return {
        'source': 'suricata',
        'timestamp': ts,
        'event_type': event_type,
        'severity': alert.get('severity'),
        'src_ip': record.get('src_ip'),
        'dst_ip': record.get('dest_ip'),
        'raw': record,
    }


def normalize_event(event):
    if not event:
        return None
    severity = event.get('severity')
    if severity is None:
        severity = 'info'
    return {
        'source': event.get('source', 'unknown'),
        'timestamp': event.get('timestamp') or datetime.now().isoformat(),
        'severity': severity,
        'src_ip': event.get('src_ip'),
        'dst_ip': event.get('dst_ip'),
        'evidence': event.get('raw'),
    }


def store_event(db_path, event):
    import sqlite3
    norm = normalize_event(event)
    if not norm:
        return False
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS monitoring_events (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, timestamp TEXT, severity TEXT, src_ip TEXT, dst_ip TEXT, evidence TEXT, created_at TEXT NOT NULL)"
        )
        # dedup by source+timestamp+src+dst
        cur = conn.execute(
            "SELECT 1 FROM monitoring_events WHERE source=? AND timestamp=? AND src_ip IS ? AND dst_ip IS ?",
            (norm['source'], norm['timestamp'], norm['src_ip'], norm['dst_ip']),
        )
        if cur.fetchone():
            conn.commit()
            return False
        conn.execute(
            "INSERT INTO monitoring_events (source, timestamp, severity, src_ip, dst_ip, evidence, created_at) VALUES (?,?,?,?,?,?,?)",
            (norm['source'], norm['timestamp'], str(norm['severity']), norm['src_ip'], norm['dst_ip'],
             json.dumps(norm['evidence']) if not isinstance(norm['evidence'], str) else norm['evidence'],
             datetime.now().isoformat()),
        )
        conn.commit()
        return True
    finally:
        conn.close()


class NetworkStateMonitor:
    """Monitor network state changes and generate monitoring events."""

    def __init__(self, network_core, user_id: int, network_id: int):
        self.network_core = network_core
        self.user_id = user_id
        self.network_id = network_id
        self._running = False
        self._thread = None
        self._interval = 60
        self._collection_count = 0
        self._last_error = None
        self._last_collected_at = None
        self._last_results = None
        self._previous_state = None

    def _state_key(self, state):
        devices = state.get('devices', {}) or {}
        links = state.get('links', []) or []
        dev_keys = sorted((name, dev.get('status'), dev.get('reachable')) for name, dev in devices.items())
        link_keys = sorted(l.get('id') for l in links if isinstance(l, dict))
        return (tuple(dev_keys), tuple(link_keys))

    def _store_state_events(self, state):
        """Compare state to previous state and emit monitoring events on changes.

        First call is a baseline and emits no events. Unchanged state emits no
        duplicate events.
        """
        timestamp = state.get('timestamp') or datetime.now().isoformat()
        devices = state.get('devices', {}) or {}
        links = state.get('links', []) or []

        current_devices = {name: dev for name, dev in devices.items() if isinstance(dev, dict)}
        current_links = {l.get('id'): l for l in links if isinstance(l, dict) and l.get('id') is not None}

        if self._previous_state is None:
            self._previous_state = state
            return

        prev_devices = self._previous_state.get('devices', {}) or {}
        prev_links = self._previous_state.get('links', []) or []
        prev_device_map = {name: dev for name, dev in prev_devices.items() if isinstance(dev, dict)}
        prev_link_map = {l.get('id'): l for l in prev_links if isinstance(l, dict) and l.get('id') is not None}

        # Device changes
        for name, dev in current_devices.items():
            if name not in prev_device_map:
                self.network_core.store_monitoring_event(
                    self.user_id, 'internal', timestamp, severity='info',
                    evidence={'event': 'device_added', 'device': name,
                              'network_id': self.network_id})
            else:
                pdev = prev_device_map[name]
                if dev.get('status') != pdev.get('status') or dev.get('reachable') != pdev.get('reachable'):
                    self.network_core.store_monitoring_event(
                        self.user_id, 'internal', timestamp, severity='warning',
                        evidence={'event': 'device_state_changed', 'device': name,
                                  'network_id': self.network_id})

        for name in prev_device_map:
            if name not in current_devices:
                self.network_core.store_monitoring_event(
                    self.user_id, 'internal', timestamp, severity='warning',
                    evidence={'event': 'device_removed', 'device': name,
                              'network_id': self.network_id})

        # Link changes
        for lid, link in current_links.items():
            if lid not in prev_link_map:
                self.network_core.store_monitoring_event(
                    self.user_id, 'internal', timestamp, severity='info',
                    evidence={'event': 'link_added', 'link_id': lid,
                              'network_id': self.network_id})

        for lid in prev_link_map:
            if lid not in current_links:
                self.network_core.store_monitoring_event(
                    self.user_id, 'internal', timestamp, severity='info',
                    evidence={'event': 'link_removed', 'link_id': lid,
                              'network_id': self.network_id})

        self._previous_state = state

    def collect_state(self):
        """Collect current network state from the latest internal simulation.

        Reachability comes from the most recent stored simulation run for
        this network (never from a live device); without a simulation run
        every device is reported unreachable/unknown rather than guessed.
        This is a one-off read: it stores no monitoring events.
        """
        core = self.network_core
        devices = core.get_network_devices(self.network_id, self.user_id)
        links = core.get_network_links(self.network_id, self.user_id)

        simulation = None
        simulation_created_at = None
        try:
            run = core.get_latest_simulation(self.network_id, self.user_id)
        except Exception:
            run = None
        if run:
            try:
                simulation = json.loads(run['result_data'] or '{}')
                simulation_created_at = run['created_at']
            except Exception:
                simulation = None

        reports_by_name = {}
        reports_by_id = {}
        reachable_names = set()
        if simulation:
            for report in simulation.get('devices', []) or []:
                if report.get('name'):
                    reports_by_name[report['name']] = report
                if report.get('id') is not None:
                    reports_by_id[report['id']] = report
            for entry in simulation.get('reachability', []) or []:
                if entry.get('reachable'):
                    if entry.get('source'):
                        reachable_names.add(entry['source'])
                    if entry.get('target'):
                        reachable_names.add(entry['target'])

        link_list = []
        links_per_device = {}
        for row in links:
            link = dict(row)
            link_list.append({
                'id': link.get('id'),
                'source': link.get('source_name'),
                'target': link.get('target_name'),
                'source_interface': link.get('source_interface'),
                'target_interface': link.get('target_interface'),
                'status': link.get('link_status') or 'up',
            })
            for endpoint in (link.get('source_name'), link.get('target_name')):
                if endpoint:
                    links_per_device[endpoint] = links_per_device.get(endpoint, 0) + 1

        device_list = {}
        for row in devices:
            dev = dict(row)
            name = dev.get('name')
            report = reports_by_name.get(name) or reports_by_id.get(dev.get('id'))
            if report:
                status = report.get('status') or 'unknown'
                interfaces = report.get('interfaces') or []
                primary_ip = report.get('primary_ip') or dev.get('ip_address')
            else:
                db_status = (dev.get('status') or 'unknown').lower()
                status = {'online': 'up', 'up': 'up', 'down': 'down'}.get(db_status, 'unknown')
                interfaces = []
                primary_ip = dev.get('ip_address')
            device_list[name] = {
                'id': dev.get('id'),
                'reachable': name in reachable_names,
                'vendor': dev.get('vendor', 'unknown'),
                'type': dev.get('device_type') or 'router',
                'device_type': dev.get('device_type') or 'router',
                'status': status,
                'interfaces': interfaces,
                'links': links_per_device.get(name, 0),
                'primary_ip': primary_ip,
                'last_simulation': simulation_created_at,
            }

        reachable_count = sum(1 for dev in device_list.values() if dev['reachable'])
        return {
            'timestamp': datetime.now().isoformat(),
            'network_id': self.network_id,
            'summary': {
                'total_devices': len(devices),
                'total_links': len(links),
                'reachable_devices': reachable_count,
                'isolated_devices': len(devices) - reachable_count,
                'links_up': sum(1 for link in link_list if link['status'] == 'up'),
                'links_down': sum(1 for link in link_list if link['status'] != 'up'),
            },
            'devices': device_list,
            'links': link_list,
            'last_simulation': simulation_created_at,
        }

    def start_continuous(self, interval: int = 60):
        """Start continuous monitoring in a background thread."""
        if self._running:
            return False, 'Already running'
        self._running = True
        try:
            self._interval = max(1, int(interval))
        except (TypeError, ValueError):
            self._interval = 60
        self._collection_count = 0
        self._last_error = None
        self._last_collected_at = None
        self._previous_state = None

        def _loop():
            import time
            while self._running:
                try:
                    results = self.collect_state()
                    self._last_results = results
                    self._last_collected_at = results.get('timestamp')
                    self._collection_count += 1
                    self._store_state_events(results)
                except Exception as e:
                    self._last_error = str(e)
                time.sleep(self._interval)

        import threading
        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return True, 'Continuous monitoring started'

    def stop_continuous(self):
        """Stop continuous monitoring."""
        if not self._running:
            return False, 'Not running'
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        return True, 'Continuous monitoring stopped'

    def is_running(self):
        """Return whether continuous monitoring is running."""
        return self._running

    def get_status(self):
        """Return current monitoring status."""
        return {
            'collection_count': self._collection_count,
            'last_error': self._last_error,
            'last_collected_at': self._last_collected_at,
            'interval': self._interval,
            'running': self._running,
        }

    def get_last_results(self):
        """Return the last collection results."""
        return self._last_results

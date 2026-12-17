import os
import difflib
import re
import json
import hashlib
import importlib.util
import sqlite3
import ipaddress
from contextlib import contextmanager
from datetime import datetime
from time import sleep
from werkzeug.security import generate_password_hash, check_password_hash

import internal_simulation
from migrations._ledger import (
    applied_migrations,
    ensure_migrations_table,
    record_migration,
)

ENV_DATABASE = 'NETWORK_SENTINEL_DATABASE'
DEFAULT_DATABASE_NAME = 'network_system.db'


def default_database_path():
    """Return the project database path this application has always used."""
    return os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        DEFAULT_DATABASE_NAME,
    )


def resolve_database_path(environ=None):
    """Return the database file to use.

    ``NETWORK_SENTINEL_DATABASE`` optionally points the application at another
    file, which is how tests and demo copies stay away from the project
    database. When the variable is missing or empty the default project
    database is used, so normal installations behave exactly as before.
    """
    environment = os.environ if environ is None else environ
    override = (environment.get(ENV_DATABASE) or '').strip()
    if not override:
        return default_database_path()
    return os.path.abspath(os.path.expanduser(override))


DATABASE = resolve_database_path()
DEFAULT_BACKUP_MINUTES = 15
SCHEMA_FILE = os.path.join(os.path.dirname(__file__), 'schema.sql')
SCHEMA_MIGRATIONS = (
    '001_internal_simulation',
    '002_network_consistency',
    '003_automation_monitoring_security',
)
MAX_NAME_LENGTH = 120
SUPPORTED_VENDORS = ('cisco', 'juniper', 'huawei')
SUPPORTED_DEVICE_TYPES = ('router', 'switch', 'firewall', 'server', 'ap')
_SCHEMA_COMPATIBLE = False
SQLITE_TIMEOUT_SECONDS = 30
SQLITE_BUSY_TIMEOUT_MS = 30000
SQLITE_LOCK_RETRIES = 3

CISCO_INTERFACE_NAME_PATTERN = r'(?:GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Tunnel|Port-channel)\s*\d+(?:/\d+)*(?:\.\d+)?'
CISCO_INTERFACE_RANGE_END_PATTERN = rf'(?:{CISCO_INTERFACE_NAME_PATTERN}|\d+(?:/\d+)*(?:\.\d+)?)'
CISCO_INTERFACE_RANGE_LOOSE_RE = re.compile(
    rf'^interface\s+range\s+({CISCO_INTERFACE_NAME_PATTERN})\s*-\s*({CISCO_INTERFACE_RANGE_END_PATTERN})$',
    re.IGNORECASE,
)
CISCO_INTERFACE_RANGE_VALID_RE = re.compile(
    rf'^interface\s+range\s+{CISCO_INTERFACE_NAME_PATTERN}\s+-\s+{CISCO_INTERFACE_RANGE_END_PATTERN}$',
    re.IGNORECASE,
)


def normalize_cisco_interface_range(line):
    match = CISCO_INTERFACE_RANGE_LOOSE_RE.match(line)
    if not match:
        return line
    return f'interface range {match.group(1).strip()} - {match.group(2).strip()}'


def cisco_interface_range_needs_fix(line):
    return bool(CISCO_INTERFACE_RANGE_LOOSE_RE.match(line)) and not bool(CISCO_INTERFACE_RANGE_VALID_RE.match(line))


_CISCO_INTERFACE_ABBREVIATIONS = {
    'gi': 'GigabitEthernet',
    'gig': 'GigabitEthernet',
    'fa': 'FastEthernet',
    'fas': 'FastEthernet',
    'eth': 'Ethernet',
    'se': 'Serial',
    'lo': 'Loopback',
    'vl': 'Vlan',
    'tu': 'Tunnel',
    'po': 'Port-channel',
}


def _expand_cisco_interface_abbrev(token):
    match = re.match(r'^(Gi|Fa|Eth|Se|Lo|Vl|Tu|Po|Gig|Fas)(\d.*)$', token, re.IGNORECASE)
    if not match:
        return token
    return _CISCO_INTERFACE_ABBREVIATIONS[match.group(1).lower()] + match.group(2)


def _syntax_autofixes(line):
    """Return (corrected_line, fix_meta) for safe, purely syntactic fixes.

    Only transformations that do not invent values are applied: abbreviated
    Cisco interface names are expanded, a Cisco CIDR suffix becomes the
    equivalent dotted mask, and a Juniper dotted mask becomes the equivalent
    CIDR prefix length.
    """
    juniper_slash_match = re.match(
        r'^set\s+interfaces\s+(\S+)\s+unit\s+0\s+family\s+inet\s+address\s+'
        r'(\d+\.\d+\.\d+\.\d+)/(\d+\.\d+\.\d+\.\d+)$',
        line,
    )
    if juniper_slash_match:
        try:
            prefixlen = ipaddress.IPv4Network(f"0.0.0.0/{juniper_slash_match.group(3)}").prefixlen
        except ValueError:
            return line, None
        fixed = (
            f'set interfaces {juniper_slash_match.group(1)} unit 0 family inet address '
            f'{juniper_slash_match.group(2)}/{prefixlen}'
        )
        return fixed, {
            'rule_id': 'juniper-ip-mask-to-cidr',
            'category': 'syntax',
            'risk': 'low',
        }

    juniper_match = re.match(
        r'^set\s+interfaces\s+(\S+)\s+unit\s+0\s+family\s+inet\s+address\s+'
        r'(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$',
        line,
    )
    if juniper_match:
        try:
            prefixlen = ipaddress.IPv4Network(f"0.0.0.0/{juniper_match.group(3)}").prefixlen
        except ValueError:
            return line, None
        fixed = (
            f'set interfaces {juniper_match.group(1)} unit 0 family inet address '
            f'{juniper_match.group(2)}/{prefixlen}'
        )
        return fixed, {
            'rule_id': 'juniper-ip-mask-to-cidr',
            'category': 'syntax',
            'risk': 'low',
        }

    cidr_match = re.match(r'^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)/(\d{1,2})$', line)
    if cidr_match:
        prefixlen = int(cidr_match.group(2))
        if not 0 <= prefixlen <= 32:
            return line, None
        mask = str(ipaddress.IPv4Network(f'0.0.0.0/{prefixlen}').netmask)
        fixed = f'ip address {cidr_match.group(1)} {mask}'
        return fixed, {
            'rule_id': 'cisco-ip-cidr-to-mask',
            'category': 'syntax',
            'risk': 'low',
        }

    interface_match = re.match(r'^interface\s+(range\s+)?(.+)$', line, re.IGNORECASE)
    if interface_match:
        is_range = bool(interface_match.group(1))
        rest = interface_match.group(2).strip()
        expanded_tokens = []
        changed = False
        for token in rest.split():
            head, sep, tail = token.partition('-')
            expanded_head = _expand_cisco_interface_abbrev(head)
            if expanded_head != head:
                changed = True
            expanded_tokens.append(expanded_head + (sep + tail if sep else ''))
        if changed:
            expanded = ' '.join(expanded_tokens)
            if is_range:
                fixed = normalize_cisco_interface_range(f'interface range {expanded}')
                rule_id = 'cisco-if-range-abbrev'
            else:
                fixed = f'interface {expanded}'
                rule_id = 'cisco-if-abbrev'
            return fixed, {'rule_id': rule_id, 'category': 'syntax', 'risk': 'low'}

    return line, None


def get_db_connection():
    conn = sqlite3.connect(DATABASE, timeout=SQLITE_TIMEOUT_SECONDS, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn



def run_database_migrations():
    """Apply pending database migrations exactly once, in order."""
    conn = get_db_connection()

    try:
        ensure_migrations_table(conn)
        conn.commit()

        applied = applied_migrations(conn)

        for version in SCHEMA_MIGRATIONS:
            if version in applied:
                continue
            _apply_migration(conn, version)

    finally:
        conn.close()


def _apply_migration(conn, version):
    """Run one migration module inside a single transaction."""
    migration_path = os.path.join(
        os.path.dirname(__file__),
        'migrations',
        f'{version}.py',
    )

    spec = importlib.util.spec_from_file_location(
        f'network_sentinel_migration_{version}',
        migration_path,
    )

    if spec is None or spec.loader is None:
        raise RuntimeError(f'Could not load migration {version}.')

    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    conn.execute('BEGIN')

    try:
        migration.migrate(conn)
        record_migration(conn, version)
        conn.commit()
    except Exception:
        conn.rollback()
        raise

def init_db():
    conn = get_db_connection()
    with open(SCHEMA_FILE, 'r', encoding='utf-8') as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
    ensure_runtime_schema()
    run_database_migrations()

def ensure_runtime_schema():
    """Kept so older call sites keep working.

    Schema upgrades now live in ``migrations/`` and are applied once by
    :func:`run_database_migrations`. Nothing is changed implicitly any more,
    so opening the application can never alter an existing database on its own.
    """
    global _SCHEMA_COMPATIBLE
    _SCHEMA_COMPATIBLE = True


def database_schema_ready():
    """Return True only when every schema migration has been applied."""
    return not pending_schema_migrations()


def pending_schema_migrations():
    """Return the migration versions this database still needs.

    Both halves are checked: the ``schema_migrations`` ledger and the objects a
    migration is supposed to create. A ledger entry without its objects (or a
    missing entry) means the database must be upgraded before it is used.
    """
    try:
        tables = {
            row['name']
            for row in query_db("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        if 'schema_migrations' not in tables:
            return list(SCHEMA_MIGRATIONS)
        applied = {
            row['version'] for row in query_db('SELECT version FROM schema_migrations')
        }
        device_columns = {
            row['name'] for row in query_db('PRAGMA table_info(devices)')
        }
        link_columns = {
            row['name'] for row in query_db('PRAGMA table_info(topology_links)')
        }
        triggers = {
            row['name']
            for row in query_db("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        }
    except sqlite3.Error:
        return list(SCHEMA_MIGRATIONS)

    needed = {version for version in SCHEMA_MIGRATIONS if version not in applied}
    migration_one_tables = (
        'networks', 'device_configs', 'network_snapshots', 'simulation_runs'
    )
    if any(table not in tables for table in migration_one_tables):
        needed.add('001_internal_simulation')
    migration_two_objects = (
        'network_id' in device_columns,
        'network_id' in link_columns,
        'trg_topology_links_scope_insert' in triggers,
        'trg_devices_network_owner_update' in triggers,
    )
    if not all(migration_two_objects):
        needed.add('002_network_consistency')
    migration_three_tables = (
        'automation_actions', 'security_findings', 'monitoring_events'
    )
    if any(table not in tables for table in migration_three_tables):
        needed.add('003_automation_monitoring_security')
    else:
        settings_columns = {
            row['name'] for row in query_db('PRAGMA table_info(settings)')
        }
        if 'automation_mode' not in settings_columns:
            needed.add('003_automation_monitoring_security')
    return [version for version in SCHEMA_MIGRATIONS if version in needed]


def migration_instructions():
    """Return the copy/paste commands that upgrade the current database file."""
    database_name = os.path.basename(DATABASE) or 'network_system.db'
    return tuple(
        f'python -m migrations.{version} {database_name} --apply-to-project-database'
        for version in SCHEMA_MIGRATIONS
    )


def query_db(query, args=(), one=False):
    conn = get_db_connection()
    try:
        cur = conn.execute(query, args)
        try:
            rows = cur.fetchall()
        finally:
            cur.close()
    finally:
        # Always release the handle, even when the query fails; on Windows an
        # open connection keeps the database file locked.
        conn.close()
    return (rows[0] if rows else None) if one else rows


def execute_db(query, args=()):
    for attempt in range(SQLITE_LOCK_RETRIES):
        conn = None
        cur = None
        try:
            conn = get_db_connection()
            cur = conn.execute(query, args)
            conn.commit()
            return cur.lastrowid
        except sqlite3.OperationalError as exc:
            if 'database is locked' not in str(exc).lower() or attempt == SQLITE_LOCK_RETRIES - 1:
                raise
            sleep(0.2 * (attempt + 1))
        finally:
            if cur is not None:
                cur.close()
            if conn is not None:
                conn.close()


@contextmanager
def database_transaction():
    """Run several statements on one connection so they commit or fail together."""
    conn = get_db_connection()
    conn.isolation_level = None
    try:
        conn.execute('BEGIN IMMEDIATE')
        yield conn
        conn.execute('COMMIT')
    except Exception:
        try:
            conn.execute('ROLLBACK')
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


# =============================================================================
# USER MANAGEMENT
# =============================================================================

def get_user_by_email(email):
    return query_db('SELECT * FROM users WHERE email = ?', (email,), one=True)


def get_user_by_id(user_id):
    return query_db('SELECT * FROM users WHERE id = ?', (user_id,), one=True)


def create_user(name, company, email, password_hash):
    existing = query_db('SELECT id FROM users LIMIT 1', one=True)
    role = 'admin' if not existing else 'user'
    return execute_db(
        'INSERT INTO users (name, company, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        (name, company, email, password_hash, role, datetime.now().isoformat())
    )


def set_user_role(user_id, role):
    execute_db('UPDATE users SET role = ? WHERE id = ?', (role, user_id))


def change_user_password(user_id, new_hash):
    execute_db('UPDATE users SET password_hash = ? WHERE id = ?', (new_hash, user_id))
    return True


# =============================================================================
# SETTINGS
# =============================================================================

def get_backup_interval(user_id):
    ensure_runtime_schema()
    row = query_db('SELECT backup_minutes FROM settings WHERE user_id = ?', (user_id,), one=True)
    if row:
        return int(row['backup_minutes'])
    return DEFAULT_BACKUP_MINUTES


def ensure_default_settings(user_id):
    row = query_db('SELECT id FROM settings WHERE user_id = ?', (user_id,), one=True)
    if not row:
        execute_db(
            'INSERT INTO settings (user_id, backup_minutes, auto_remediate) VALUES (?, ?, ?)',
            (user_id, DEFAULT_BACKUP_MINUTES, 0)
        )


def get_user_settings(user_id):
    ensure_default_settings(user_id)
    return query_db('SELECT * FROM settings WHERE user_id = ?', (user_id,), one=True)


def update_user_settings(user_id, **kwargs):
    ensure_runtime_schema()
    sets = []
    vals = []
    for k, v in kwargs.items():
        sets.append(f'{k} = ?')
        vals.append(v)
    vals.append(user_id)
    execute_db(f'UPDATE settings SET {", ".join(sets)} WHERE user_id = ?', vals)


# =============================================================================
# SNAPSHOTS / BACKUPS
# =============================================================================

def save_snapshot(user_id, name, config_text, device_name=None, snapshot_type='manual'):
    execute_db(
        'INSERT INTO snapshots (user_id, name, config_text, device_name, snapshot_type, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        (user_id, name, config_text, device_name, snapshot_type, datetime.now().isoformat())
    )


def get_user_snapshots(user_id):
    return query_db('SELECT * FROM snapshots WHERE user_id = ? ORDER BY created_at DESC', (user_id,))


def get_snapshot_by_id(snapshot_id, user_id):
    return query_db('SELECT * FROM snapshots WHERE id = ? AND user_id = ?', (snapshot_id, user_id), one=True)


def delete_snapshot(snapshot_id, user_id):
    execute_db('DELETE FROM snapshots WHERE id = ? AND user_id = ?', (snapshot_id, user_id))


# =============================================================================
# LOGGING
# =============================================================================

def add_log(user_id, action, details, ip_address=None):
    execute_db(
        'INSERT INTO logs (user_id, action, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?)',
        (user_id, action, details, ip_address, datetime.now().isoformat())
    )


def get_user_logs(user_id, limit=200):
    return query_db(
        'SELECT l.*, u.name as user_name FROM logs l JOIN users u ON l.user_id = u.id WHERE l.user_id = ? ORDER BY l.created_at DESC LIMIT ?',
        (user_id, limit)
    )


def get_user_change_log(user_id, limit=50):
    """Return the user's own meaningful changes, newest first.

    Plain sign-ins (and onboarding toggles) are navigation, not changes, so
    they are excluded; everything is scoped to the requesting user.
    """
    return query_db(
        '''SELECT l.*, u.name as user_name FROM logs l
           JOIN users u ON l.user_id = u.id
           WHERE l.user_id = ?
             AND l.action NOT IN ('login', 'logout', 'onboarding_dismiss', 'onboarding_reopen')
           ORDER BY l.created_at DESC, l.id DESC LIMIT ?''',
        (user_id, limit),
    )


def _settings_has_column(column):
    conn = get_db_connection()
    try:
        rows = conn.execute('PRAGMA table_info(settings)').fetchall()
        return any(row[1] == column for row in rows)
    finally:
        conn.close()


def get_onboarding_dismissed(user_id):
    """Whether the user has dismissed the dashboard onboarding guide."""
    if _settings_has_column('onboarding_dismissed'):
        row = query_db(
            'SELECT onboarding_dismissed FROM settings WHERE user_id = ?',
            (user_id,), one=True,
        )
        return bool(row and row['onboarding_dismissed'])
    # Fallback for databases that have not run migration 003 yet: the
    # latest onboarding log entry is the source of truth.
    row = query_db(
        '''SELECT action FROM logs
           WHERE user_id = ? AND action IN ('onboarding_dismiss', 'onboarding_reopen')
           ORDER BY id DESC LIMIT 1''',
        (user_id,), one=True,
    )
    return bool(row and row['action'] == 'onboarding_dismiss')


def set_onboarding_dismissed(user_id, dismissed):
    ensure_default_settings(user_id)
    if _settings_has_column('onboarding_dismissed'):
        execute_db(
            'UPDATE settings SET onboarding_dismissed = ? WHERE user_id = ?',
            (1 if dismissed else 0, user_id),
        )
    add_log(
        user_id,
        'onboarding_dismiss' if dismissed else 'onboarding_reopen',
        'Dismissed the onboarding guide.' if dismissed else 'Reopened the onboarding guide.',
    )


def get_all_logs(limit=500):
    return query_db(
        'SELECT l.*, u.name as user_name, u.company as user_company FROM logs l JOIN users u ON l.user_id = u.id ORDER BY l.created_at DESC LIMIT ?',
        (limit,)
    )


# =============================================================================
# CONFIGS
# =============================================================================

def save_user_config(user_id, raw_config):
    return execute_db(
        'INSERT OR REPLACE INTO configs (user_id, config_text, updated_at) VALUES (?, ?, ?)',
        (user_id, raw_config, datetime.now().isoformat())
    )


def get_last_config(user_id):
    return query_db('SELECT config_text FROM configs WHERE user_id = ? ORDER BY updated_at DESC LIMIT 1', (user_id,), one=True)


# =============================================================================
# NETWORKS
# =============================================================================

def _clean_text(value, field, maximum=MAX_NAME_LENGTH, required=True):
    text = (value or '').strip()
    if not text:
        if required:
            raise ValueError(f'{field} is required.')
        return None
    if len(text) > maximum:
        raise ValueError(f'{field} must be {maximum} characters or fewer.')
    return text


def normalize_vendor(vendor, default='cisco'):
    value = (vendor or default).strip().lower()
    if value not in SUPPORTED_VENDORS:
        raise ValueError(f'Unsupported vendor: {vendor}')
    return value


def normalize_device_type(device_type, default='router'):
    value = (device_type or default).strip().lower()
    aliases = {'access_point': 'ap', 'access point': 'ap', 'host': 'server'}
    value = aliases.get(value, value)
    if value not in SUPPORTED_DEVICE_TYPES:
        raise ValueError(f'Unsupported device type: {device_type}')
    return value


def normalize_ip_address(value):
    """Return a validated IPv4/IPv6 address, or None when it is left blank."""
    text = (value or '').strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError(f'Invalid IP address: {text}') from exc


def get_user_networks(user_id):
    return query_db(
        '''SELECT n.*,
           (SELECT COUNT(*) FROM devices d
             WHERE d.network_id = n.id AND d.user_id = n.user_id) AS device_count,
           (SELECT COUNT(*) FROM topology_links tl
             WHERE tl.network_id = n.id AND tl.user_id = n.user_id) AS link_count
           FROM networks n
           WHERE n.user_id = ?
           ORDER BY n.name''',
        (user_id,),
    )


def get_network_by_id(network_id, user_id):
    """Return a network only when it belongs to the given user."""
    if not network_id:
        return None
    return query_db(
        'SELECT * FROM networks WHERE id = ? AND user_id = ?',
        (network_id, user_id),
        one=True,
    )


def create_network(user_id, name, description=''):
    """Create an empty network owned by ``user_id``."""
    network_name = _clean_text(name, 'Network name')
    clean_description = _clean_text(description, 'Description', maximum=500, required=False)

    if query_db(
        'SELECT id FROM networks WHERE user_id = ? AND name = ?',
        (user_id, network_name),
        one=True,
    ):
        raise ValueError(f'A network named "{network_name}" already exists.')

    now = datetime.now().isoformat(timespec='seconds')
    return execute_db(
        '''INSERT INTO networks (user_id, name, description, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)''',
        (user_id, network_name, clean_description, 'active', now, now),
    )


def update_network(network_id, user_id, name=None, description=None, status=None):
    """Update network metadata after checking ownership."""
    network = get_network_by_id(network_id, user_id)
    if not network:
        raise ValueError('Network not found.')

    updates = {}
    if name is not None:
        network_name = _clean_text(name, 'Network name')
        duplicate = query_db(
            'SELECT id FROM networks WHERE user_id = ? AND name = ? AND id <> ?',
            (user_id, network_name, network_id),
            one=True,
        )
        if duplicate:
            raise ValueError(f'A network named "{network_name}" already exists.')
        updates['name'] = network_name
    if description is not None:
        updates['description'] = _clean_text(
            description, 'Description', maximum=500, required=False
        )
    if status is not None:
        updates['status'] = _clean_text(status, 'Status', maximum=32)

    if not updates:
        return network

    updates['updated_at'] = datetime.now().isoformat(timespec='seconds')
    assignments = ', '.join(f'{column} = ?' for column in updates)
    execute_db(
        f'UPDATE networks SET {assignments} WHERE id = ? AND user_id = ?',
        list(updates.values()) + [network_id, user_id],
    )
    return get_network_by_id(network_id, user_id)


def delete_network(network_id, user_id):
    """Delete a network with its devices, links, configs and history."""
    network = get_network_by_id(network_id, user_id)
    if not network:
        raise ValueError('Network not found.')

    with database_transaction() as conn:
        device_ids = [
            row['id']
            for row in conn.execute(
                'SELECT id FROM devices WHERE network_id = ? AND user_id = ?',
                (network_id, user_id),
            )
        ]
        conn.execute(
            'DELETE FROM topology_links WHERE user_id = ? AND network_id = ?',
            (user_id, network_id),
        )
        _delete_devices(conn, user_id, device_ids)
        # Snapshots and simulation runs describe this network only. They are
        # removed here explicitly so the behaviour does not depend on cascade
        # settings, and no orphaned history is left behind.
        conn.execute(
            'DELETE FROM network_snapshots WHERE user_id = ? AND network_id = ?',
            (user_id, network_id),
        )
        conn.execute(
            'DELETE FROM simulation_runs WHERE user_id = ? AND network_id = ?',
            (user_id, network_id),
        )
        conn.execute(
            'DELETE FROM networks WHERE id = ? AND user_id = ?',
            (network_id, user_id),
        )
    return True


# =============================================================================
# DEVICES
# =============================================================================

def add_device(user_id, name, device_type, vendor='cisco', ip_address=None, network_id=None):
    """Create a device and return its id."""
    return create_device(
        user_id,
        name,
        device_type=device_type,
        vendor=vendor,
        ip_address=ip_address,
        network_id=network_id,
    )


def create_device(user_id, name, device_type='router', vendor='cisco',
                  ip_address=None, network_id=None, config_text=None,
                  source='manual'):
    """Create or update a device and store its configuration.

    Re-importing the same device name inside the same network updates the
    existing record instead of creating a duplicate.
    """
    device_name = _clean_text(name, 'Device name')
    clean_type = normalize_device_type(device_type)
    clean_vendor = normalize_vendor(vendor)
    clean_ip = normalize_ip_address(ip_address)

    if network_id is not None:
        network = get_network_by_id(network_id, user_id)
        if not network:
            raise ValueError('Network not found.')

    existing = query_db(
        'SELECT * FROM devices WHERE user_id = ? AND name = ? AND network_id IS ?',
        (user_id, device_name, network_id),
        one=True,
    )

    now = datetime.now().isoformat(timespec='seconds')
    if existing:
        device_id = existing['id']
        execute_db(
            '''UPDATE devices
               SET device_type = ?, vendor = ?, ip_address = ?, last_seen = ?
               WHERE id = ? AND user_id = ?''',
            (clean_type, clean_vendor, clean_ip, now, device_id, user_id),
        )
    else:
        device_id = execute_db(
            '''INSERT INTO devices
               (user_id, name, device_type, vendor, ip_address, status,
                last_seen, created_at, network_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (user_id, device_name, clean_type, clean_vendor, clean_ip,
             'unknown', now, now, network_id),
        )

    if config_text and config_text.strip():
        latest = get_device_config(device_id, user_id)
        if not latest or latest['config_text'].strip() != config_text.strip():
            save_device_config(device_id, user_id, config_text, source=source)

    return device_id


def update_device(device_id, user_id, name=None, device_type=None,
                  vendor=None, ip_address=None):
    """Update device attributes after checking ownership."""
    device = get_device_by_id(device_id, user_id)
    if not device:
        raise ValueError('Device not found.')

    updates = {}
    if name is not None:
        device_name = _clean_text(name, 'Device name')
        duplicate = query_db(
            '''SELECT id FROM devices
               WHERE user_id = ? AND name = ? AND network_id IS ? AND id <> ?''',
            (user_id, device_name, device['network_id'], device_id),
            one=True,
        )
        if duplicate:
            raise ValueError(f'A device named "{device_name}" already exists here.')
        updates['name'] = device_name
    if device_type is not None:
        updates['device_type'] = normalize_device_type(device_type)
    if vendor is not None:
        updates['vendor'] = normalize_vendor(vendor)
    if ip_address is not None:
        updates['ip_address'] = normalize_ip_address(ip_address)

    if not updates:
        return device

    assignments = ', '.join(f'{column} = ?' for column in updates)
    execute_db(
        f'UPDATE devices SET {assignments} WHERE id = ? AND user_id = ?',
        list(updates.values()) + [device_id, user_id],
    )
    return get_device_by_id(device_id, user_id)


def assign_device_to_network(device_id, user_id, network_id):
    """Attach a standalone (legacy) device to one of the user's networks."""
    device = get_device_by_id(device_id, user_id)
    if not device:
        raise ValueError('Device not found.')

    network = get_network_by_id(network_id, user_id)
    if not network:
        raise ValueError('Network not found.')

    duplicate = query_db(
        'SELECT id FROM devices WHERE user_id = ? AND name = ? AND network_id = ? AND id <> ?',
        (user_id, device['name'], network_id, device_id),
        one=True,
    )
    if duplicate:
        raise ValueError(
            f'Network "{network["name"]}" already contains a device named "{device["name"]}".'
        )

    try:
        with database_transaction() as conn:
            conn.execute(
                'UPDATE devices SET network_id = ? WHERE id = ? AND user_id = ?',
                (network_id, device_id, user_id),
            )
            # Only links whose two endpoints now live in this network are
            # scoped to it; a link to a still unassigned device stays a legacy
            # link instead of being silently pulled into this network.
            conn.execute(
                '''UPDATE topology_links SET network_id = ?
                   WHERE user_id = ? AND network_id IS NULL
                     AND (source_device_id = ? OR target_device_id = ?)
                     AND source_device_id IN (
                         SELECT id FROM devices WHERE user_id = ? AND network_id = ?
                     )
                     AND target_device_id IN (
                         SELECT id FROM devices WHERE user_id = ? AND network_id = ?
                     )''',
                (
                    network_id, user_id, device_id, device_id,
                    user_id, network_id, user_id, network_id,
                ),
            )
    except sqlite3.IntegrityError as error:
        raise ValueError(f'The device could not be added to the network: {error}') from error

    return get_device_by_id(device_id, user_id)


def get_user_devices(user_id):
    ensure_runtime_schema()
    return query_db(
        '''SELECT d.*, n.name AS network_name
           FROM devices d
           LEFT JOIN networks n ON n.id = d.network_id
           WHERE d.user_id = ?
           ORDER BY d.name''',
        (user_id,),
    )


def get_network_devices(network_id, user_id):
    return query_db(
        'SELECT * FROM devices WHERE network_id = ? AND user_id = ? ORDER BY name',
        (network_id, user_id),
    )


def get_unassigned_devices(user_id):
    """Legacy devices that do not belong to a network yet."""
    return query_db(
        'SELECT * FROM devices WHERE user_id = ? AND network_id IS NULL ORDER BY name',
        (user_id,),
    )


def get_device_by_id(device_id, user_id):
    ensure_runtime_schema()
    return query_db(
        '''SELECT d.*, n.name AS network_name
           FROM devices d
           LEFT JOIN networks n ON n.id = d.network_id
           WHERE d.id = ? AND d.user_id = ?''',
        (device_id, user_id),
        one=True,
    )


def update_device_status(device_id, status, user_id=None):
    """Set the operational status the simulator reported for a device."""
    if user_id is not None and not get_device_by_id(device_id, user_id):
        raise ValueError('Device not found.')
    execute_db(
        'UPDATE devices SET status = ?, last_seen = ? WHERE id = ?',
        (status, datetime.now().isoformat(timespec='seconds'), device_id),
    )


def delete_device(device_id, user_id):
    """Delete a device and everything that depends on it."""
    device = get_device_by_id(device_id, user_id)
    if not device:
        raise ValueError('Device not found.')

    with database_transaction() as conn:
        _delete_devices(conn, user_id, [device_id])
    return True


def _delete_devices(conn, user_id, device_ids):
    """Delete devices plus links, configs and alerts that reference them."""
    device_ids = [int(device_id) for device_id in device_ids]
    if not device_ids:
        return
    placeholders = ', '.join('?' for _ in device_ids)

    conn.execute(
        f'''DELETE FROM topology_links
            WHERE user_id = ?
              AND (source_device_id IN ({placeholders})
                   OR target_device_id IN ({placeholders}))''',
        [user_id] + device_ids + device_ids,
    )
    conn.execute(
        f'DELETE FROM device_configs WHERE user_id = ? AND device_id IN ({placeholders})',
        [user_id] + device_ids,
    )
    conn.execute(
        f'UPDATE alerts SET device_id = NULL WHERE user_id = ? AND device_id IN ({placeholders})',
        [user_id] + device_ids,
    )
    conn.execute(
        f'DELETE FROM devices WHERE user_id = ? AND id IN ({placeholders})',
        [user_id] + device_ids,
    )


# =============================================================================
# DEVICE CONFIGURATIONS
# =============================================================================

def save_device_config(device_id, user_id, config_text, source='manual'):
    """Store a new configuration version for a device owned by ``user_id``."""
    device = get_device_by_id(device_id, user_id)
    if not device:
        raise ValueError('Device not found.')

    text = (config_text or '').strip()
    if not text:
        raise ValueError('Configuration text is empty.')

    now = datetime.now().isoformat(timespec='seconds')
    with database_transaction() as conn:
        row = conn.execute(
            '''SELECT COALESCE(MAX(version), 0) AS last_version
               FROM device_configs WHERE device_id = ? AND user_id = ?''',
            (device_id, user_id),
        ).fetchone()
        version = int(row['last_version']) + 1
        conn.execute(
            '''INSERT INTO device_configs
               (user_id, device_id, config_text, version, source, created_at)
               VALUES (?, ?, ?, ?, ?, ?)''',
            (user_id, device_id, text, version, _clean_text(source, 'Source', maximum=32), now),
        )
    return version


def get_device_config(device_id, user_id):
    """Return the latest saved configuration for a device."""
    return query_db(
        '''SELECT * FROM device_configs
           WHERE device_id = ? AND user_id = ?
           ORDER BY version DESC LIMIT 1''',
        (device_id, user_id),
        one=True,
    )


def get_device_config_versions(device_id, user_id, limit=20):
    return query_db(
        '''SELECT id, device_id, version, source, created_at, config_text
           FROM device_configs
           WHERE device_id = ? AND user_id = ?
           ORDER BY version DESC LIMIT ?''',
        (device_id, user_id, limit),
    )


# =============================================================================
# TOPOLOGY LINKS
# =============================================================================

def validate_link(user_id, source_device_id, target_device_id, network_id=None):
    """Return ``(ok, error, source_device, target_device, network_id)``."""
    try:
        source_id = int(source_device_id)
        target_id = int(target_device_id)
    except (TypeError, ValueError):
        return False, 'Select a source and a target device.', None, None, None

    if source_id == target_id:
        return False, 'A device cannot be linked to itself.', None, None, None

    source = get_device_by_id(source_id, user_id)
    target = get_device_by_id(target_id, user_id)
    if not source or not target:
        return False, 'Both devices must exist and belong to you.', None, None, None

    if source['network_id'] and target['network_id'] \
            and source['network_id'] != target['network_id']:
        return False, 'Devices from different networks cannot be linked.', source, target, None

    resolved_network = network_id
    if resolved_network in ('', None):
        resolved_network = source['network_id'] or target['network_id']
    else:
        try:
            resolved_network = int(resolved_network)
        except (TypeError, ValueError):
            return False, 'Invalid network selection.', source, target, None
        if not get_network_by_id(resolved_network, user_id):
            return False, 'Network not found.', source, target, None

    # A link only exists inside one network, so both endpoints must belong to
    # it. A device that is not assigned yet has to join the network first.
    if resolved_network is not None:
        for device in (source, target):
            if device['network_id'] != resolved_network:
                return False, (
                    'Both devices must belong to the same network. '
                    'Add the unassigned device to the network first.'
                ), source, target, None

    return True, None, source, target, resolved_network


def add_link(user_id, source_device_id, target_device_id, source_interface=None,
             target_interface=None, network_id=None):
    """Create a validated topology link and return its id."""
    ok, error, source, target, resolved_network = validate_link(
        user_id, source_device_id, target_device_id, network_id
    )
    if not ok:
        raise ValueError(error)

    source_interface = _clean_text(source_interface, 'Source interface', maximum=64, required=False)
    target_interface = _clean_text(target_interface, 'Target interface', maximum=64, required=False)

    duplicate = query_db(
        '''SELECT id FROM topology_links
           WHERE user_id = ? AND source_device_id = ? AND target_device_id = ?
             AND COALESCE(source_interface, '') = COALESCE(?, '')
             AND COALESCE(target_interface, '') = COALESCE(?, '')''',
        (user_id, source['id'], target['id'], source_interface, target_interface),
        one=True,
    )
    if duplicate:
        raise ValueError('This link already exists.')

    return execute_db(
        '''INSERT INTO topology_links
           (user_id, source_device_id, target_device_id, source_interface,
            target_interface, link_status, network_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)''',
        (user_id, source['id'], target['id'], source_interface,
         target_interface, 'up', resolved_network),
    )


def get_user_links(user_id):
    return query_db(
        '''SELECT tl.*, n.name as network_name,
           d1.name as source_name, d1.vendor as source_vendor, d1.device_type as source_type,
           d2.name as target_name, d2.vendor as target_vendor, d2.device_type as target_type
           FROM topology_links tl
           JOIN devices d1 ON tl.source_device_id = d1.id
           JOIN devices d2 ON tl.target_device_id = d2.id
           LEFT JOIN networks n ON tl.network_id = n.id
           WHERE tl.user_id = ?
           ORDER BY tl.id''',
        (user_id,)
    )


def get_network_links(network_id, user_id):
    return query_db(
        '''SELECT tl.*,
           d1.name as source_name, d1.vendor as source_vendor, d1.device_type as source_type,
           d2.name as target_name, d2.vendor as target_vendor, d2.device_type as target_type
           FROM topology_links tl
           JOIN devices d1 ON tl.source_device_id = d1.id
           JOIN devices d2 ON tl.target_device_id = d2.id
           WHERE tl.user_id = ? AND tl.network_id = ?
           ORDER BY tl.id''',
        (user_id, network_id)
    )


def get_device_links(device_id, user_id):
    return query_db(
        '''SELECT tl.*,
           d1.name as source_name, d2.name as target_name
           FROM topology_links tl
           JOIN devices d1 ON tl.source_device_id = d1.id
           JOIN devices d2 ON tl.target_device_id = d2.id
           WHERE tl.user_id = ?
             AND (tl.source_device_id = ? OR tl.target_device_id = ?)
           ORDER BY tl.id''',
        (user_id, device_id, device_id)
    )


def delete_link(link_id, user_id):
    """Delete a link owned by the user, returning False when it is missing."""
    link = query_db(
        'SELECT id FROM topology_links WHERE id = ? AND user_id = ?',
        (link_id, user_id),
        one=True,
    )
    if not link:
        return False
    execute_db('DELETE FROM topology_links WHERE id = ? AND user_id = ?', (link_id, user_id))
    return True


# =============================================================================
# MULTI-DEVICE CONFIGURATION BLOCKS
# =============================================================================

DEVICE_MARKER_RE = re.compile(
    r'^\s*(?:!|#|//)?\s*[-=*]{2,}\s*(?:device|host)\s*[:=]\s*([A-Za-z0-9_.\-]+)'
    r'\s*[-=*]{2,}\s*$',
    re.IGNORECASE,
)

HOSTNAME_LINE_RE = re.compile(
    r'^\s*(?:hostname|sysname)\s+([A-Za-z0-9_.\-]+)\s*$'
    r'|^\s*set\s+system\s+host-name\s+([A-Za-z0-9_.\-]+)\s*$',
    re.IGNORECASE,
)


def _hostname_of(line):
    match = HOSTNAME_LINE_RE.match(line)
    if not match:
        return None
    return match.group(1) or match.group(2)


def _unique_block_name(name, used):
    base = (name or '').strip() or 'Device'
    candidate = base
    suffix = 2
    while candidate.lower() in used:
        candidate = f'{base}-{suffix}'
        suffix += 1
    used.add(candidate.lower())
    return candidate


def _is_next_device_header_line(line, next_name):
    stripped = line.strip()
    comment = re.match(r'^(?:!|#|//)\s*(.*?)\s*$', stripped)
    if not comment:
        return False
    content = comment.group(1)
    if next_name and re.search(r'\b' + re.escape(next_name) + r'\b', content, re.IGNORECASE):
        return True
    return bool(
        re.search(r'[-=*_]{2,}', content)
        and re.search(r'\b(device|host|router|switch)\b', content, re.IGNORECASE)
    )


def _trim_trailing_device_header(block_lines, next_name):
    """Drop the next device's separator/header comments from a block's tail.

    Only trailing separator comments (and bare comment separators directly
    above them) are removed; ordinary trailing comments stay.
    """
    lines = list(block_lines)
    removed = False
    while lines:
        last = lines[-1]
        if not last.strip():
            lines.pop()
            continue
        if _is_next_device_header_line(last, next_name):
            lines.pop()
            removed = True
            continue
        if removed and re.match(r'^\s*(?:!|#|//)\s*$', last):
            lines.pop()
            continue
        break
    return lines


def analyze_config_devices(config_text, vendor='auto'):
    """Split one configuration into per-device blocks for user review.

    Blocks are found from explicit markers (``! === device: R1 ===``) or from
    ``hostname``/``sysname``/``set system host-name`` lines. When neither is
    present the whole text is returned as one block flagged ``needs_review`` so
    nothing is ever created as a device without the user seeing it first.
    """
    text = (config_text or '').strip()
    if not text:
        return []

    lines = text.splitlines()
    markers = [
        (index, DEVICE_MARKER_RE.match(line))
        for index, line in enumerate(lines)
    ]
    markers = [(index, match) for index, match in markers if match]

    blocks = []
    if markers:
        for position, (index, match) in enumerate(markers):
            end = markers[position + 1][0] if position + 1 < len(markers) else len(lines)
            body = lines[index + 1:end]
            if position == 0 and index:
                # Global lines above the first marker belong to the first device.
                body = lines[:index] + body
            if position + 1 < len(markers):
                body = _trim_trailing_device_header(body, markers[position + 1][1].group(1))
            blocks.append({
                'name': match.group(1),
                'identified_by': 'marker',
                'lines': body,
                'needs_review': False,
            })
    else:
        hostnames = [
            (index, _hostname_of(line)) for index, line in enumerate(lines)
        ]
        hostnames = [(index, name) for index, name in hostnames if name]
        if hostnames:
            for position, (index, hostname) in enumerate(hostnames):
                end = (
                    hostnames[position + 1][0]
                    if position + 1 < len(hostnames)
                    else len(lines)
                )
                block_lines = lines[0 if position == 0 else index:end]
                if position + 1 < len(hostnames):
                    block_lines = _trim_trailing_device_header(
                        block_lines, hostnames[position + 1][1]
                    )
                blocks.append({
                    'name': hostname,
                    'identified_by': 'hostname',
                    'lines': block_lines,
                    'needs_review': False,
                })
        else:
            blocks.append({
                'name': '',
                'identified_by': 'fallback',
                'lines': lines,
                'needs_review': True,
            })

    used_names = set()
    devices = []
    for number, block in enumerate(blocks, start=1):
        block_lines = block['lines']
        block_text = '\n'.join(block_lines).strip()
        if not block_text:
            continue

        hostname = next(
            (name for name in (_hostname_of(line) for line in block_lines) if name),
            None,
        )
        suggested = block['name'] or hostname or f'Device {number}'
        name = _unique_block_name(suggested, used_names)
        block_vendor = vendor if vendor in SUPPORTED_VENDORS else detect_vendor(block_text)
        lowered = block_text.lower()
        if 'switchport ' in lowered or 'port link-type' in lowered:
            block_type = 'switch'
        elif 'firewall' in lowered or 'security-policy' in lowered:
            block_type = 'firewall'
        else:
            block_type = 'router'

        devices.append({
            'name': name,
            'vendor': block_vendor,
            'device_type': block_type,
            'identified_by': block['identified_by'],
            'needs_review': block['needs_review'] or not hostname,
            'line_count': len([line for line in block_lines if line.strip()]),
            'config_text': block_text,
        })
    return devices


# =============================================================================
# INTERNAL NETWORK SIMULATION
# =============================================================================

def build_network_model(network_id, user_id):
    """Collect the stored data the internal simulator needs for one network."""
    network = get_network_by_id(network_id, user_id)
    if not network:
        raise ValueError('Network not found.')

    devices = []
    for device in get_network_devices(network_id, user_id):
        config = get_device_config(device['id'], user_id)
        devices.append({
            'id': device['id'],
            'name': device['name'],
            'vendor': device['vendor'],
            'device_type': device['device_type'],
            'ip_address': device['ip_address'],
            'config_text': config['config_text'] if config else '',
        })

    links = [
        {
            'id': link['id'],
            'source_device_id': link['source_device_id'],
            'target_device_id': link['target_device_id'],
            'source_interface': link['source_interface'],
            'target_interface': link['target_interface'],
            'link_status': link['link_status'],
        }
        for link in get_network_links(network_id, user_id)
    ]

    return {
        'network': {'id': network['id'], 'name': network['name']},
        'devices': devices,
        'links': links,
    }


def run_network_simulation(network_id, user_id):
    """Simulate one network, store the run and refresh device statuses."""
    model = build_network_model(network_id, user_id)
    result = internal_simulation.simulate_network(model)

    created_at = datetime.now().isoformat(timespec='seconds')
    reports = {report['id']: report for report in result['devices']}

    with database_transaction() as conn:
        cursor = conn.execute(
            '''INSERT INTO simulation_runs
               (user_id, network_id, status, input_data, result_data,
                created_at, completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)''',
            (
                user_id,
                network_id,
                'completed',
                json.dumps(model, sort_keys=True),
                json.dumps(result, sort_keys=True),
                created_at,
                created_at,
            ),
        )
        run_id = cursor.lastrowid

        for device in model['devices']:
            report = reports.get(device['id'])
            status = 'unknown'
            if report:
                status = 'online' if report['status'] == 'up' else 'down'
            conn.execute(
                'UPDATE devices SET status = ? WHERE id = ? AND user_id = ?',
                (status, device['id'], user_id),
            )

    result['run_id'] = run_id
    result['created_at'] = created_at
    return result


def get_simulation_runs(network_id, user_id, limit=10):
    return query_db(
        '''SELECT * FROM simulation_runs
           WHERE network_id = ? AND user_id = ?
           ORDER BY id DESC LIMIT ?''',
        (network_id, user_id, limit),
    )


def get_latest_simulation(network_id, user_id):
    """Return the newest simulation row for a network, or None."""
    return query_db(
        '''SELECT * FROM simulation_runs
           WHERE network_id = ? AND user_id = ?
           ORDER BY id DESC LIMIT 1''',
        (network_id, user_id),
        one=True,
    )


# =============================================================================
# FULL NETWORK SNAPSHOTS
# =============================================================================

SNAPSHOT_VERSION = 1


def _snapshot_payload(network, devices, links):
    return {
        'version': SNAPSHOT_VERSION,
        'network': {
            'id': network['id'],
            'name': network['name'],
            'description': network['description'],
            'status': network['status'],
        },
        'devices': [
            {
                'name': device['name'],
                'device_type': device['device_type'],
                'vendor': device['vendor'],
                'ip_address': device['ip_address'],
                'status': device['status'],
                'config_text': device['config_text'],
            }
            for device in devices
        ],
        'links': [
            {
                'source': link['source'],
                'target': link['target'],
                'source_interface': link['source_interface'],
                'target_interface': link['target_interface'],
                'link_status': link['link_status'],
            }
            for link in links
        ],
    }


def save_network_snapshot(network_id, user_id, name=None):
    """Store the complete state of one network as a restorable snapshot."""
    network = get_network_by_id(network_id, user_id)
    if not network:
        raise ValueError('Network not found.')

    devices = []
    for device in get_network_devices(network_id, user_id):
        config = get_device_config(device['id'], user_id)
        devices.append({
            'name': device['name'],
            'device_type': device['device_type'],
            'vendor': device['vendor'],
            'ip_address': device['ip_address'],
            'status': device['status'],
            'config_text': config['config_text'] if config else '',
        })

    links = [
        {
            'source': link['source_name'],
            'target': link['target_name'],
            'source_interface': link['source_interface'],
            'target_interface': link['target_interface'],
            'link_status': link['link_status'],
        }
        for link in get_network_links(network_id, user_id)
    ]

    payload = _snapshot_payload(network, devices, links)
    snapshot_name = _clean_text(name, 'Snapshot name', required=False) or (
        f'{network["name"]} snapshot {datetime.now().strftime("%Y-%m-%d %H:%M")}'
    )

    return execute_db(
        '''INSERT INTO network_snapshots
           (user_id, network_id, name, snapshot_data, created_at)
           VALUES (?, ?, ?, ?, ?)''',
        (
            user_id,
            network_id,
            snapshot_name,
            json.dumps(payload, sort_keys=True),
            datetime.now().isoformat(timespec='seconds'),
        ),
    )


def get_network_snapshots(network_id, user_id):
    return query_db(
        '''SELECT * FROM network_snapshots
           WHERE network_id = ? AND user_id = ?
           ORDER BY id DESC''',
        (network_id, user_id),
    )


def get_user_network_snapshots(user_id):
    return query_db(
        '''SELECT ns.*, n.name AS network_name
           FROM network_snapshots ns
           JOIN networks n ON n.id = ns.network_id
           WHERE ns.user_id = ?
           ORDER BY ns.id DESC''',
        (user_id,),
    )


def get_network_snapshot_by_id(snapshot_id, user_id):
    return query_db(
        '''SELECT ns.*, n.name AS network_name
           FROM network_snapshots ns
           JOIN networks n ON n.id = ns.network_id
           WHERE ns.id = ? AND ns.user_id = ? AND n.user_id = ?''',
        (snapshot_id, user_id, user_id),
        one=True,
    )


def delete_network_snapshot(snapshot_id, user_id):
    snapshot = get_network_snapshot_by_id(snapshot_id, user_id)
    if not snapshot:
        return False
    execute_db(
        'DELETE FROM network_snapshots WHERE id = ? AND user_id = ?',
        (snapshot_id, user_id),
    )
    return True


def _snapshot_devices(snapshot):
    """Parse and validate the device list stored inside a snapshot."""
    try:
        payload = json.loads(snapshot['snapshot_data'])
    except (TypeError, ValueError) as exc:
        raise ValueError('Snapshot data is damaged and cannot be restored.') from exc

    devices = payload.get('devices') or []
    links = payload.get('links') or []
    names = [device.get('name') for device in devices]
    if len(set(names)) != len(names) or not all(names):
        raise ValueError('Snapshot device names are missing or duplicated.')

    for link in links:
        if link.get('source') not in names or link.get('target') not in names:
            raise ValueError('Snapshot contains a link with an unknown device.')
        if link.get('source') == link.get('target'):
            raise ValueError('Snapshot contains a link from a device to itself.')

    return payload, devices, links


def restore_network_snapshot(snapshot_id, user_id):
    """Replace one network with the state stored in a snapshot."""
    snapshot = get_network_snapshot_by_id(snapshot_id, user_id)
    if not snapshot:
        raise ValueError('Snapshot not found.')

    network = get_network_by_id(snapshot['network_id'], user_id)
    if not network:
        raise ValueError('Network not found.')

    payload, devices, links = _snapshot_devices(snapshot)
    metadata = payload.get('network') or {}
    now = datetime.now().isoformat(timespec='seconds')
    name_to_id = {}
    reassigned_alerts = 0

    with database_transaction() as conn:
        existing_ids = [
            row['id']
            for row in conn.execute(
                'SELECT id FROM devices WHERE network_id = ? AND user_id = ?',
                (network['id'], user_id),
            )
        ]
        # Alerts survive a restore; remember which device each one pointed at so
        # it can follow the recreated device instead of silently losing its link.
        alert_links = []
        if existing_ids:
            placeholders = ', '.join('?' for _ in existing_ids)
            alert_links = [
                (row['name'], row['id'])
                for row in conn.execute(
                    f'''SELECT a.id AS id, d.name AS name
                        FROM alerts a
                        JOIN devices d ON d.id = a.device_id
                        WHERE a.user_id = ? AND a.device_id IN ({placeholders})''',
                    [user_id] + existing_ids,
                )
            ]
        conn.execute(
            'DELETE FROM topology_links WHERE user_id = ? AND network_id = ?',
            (user_id, network['id']),
        )
        _delete_devices(conn, user_id, existing_ids)
        # Stored simulation reports describe the devices that were just
        # replaced, so they are cleared instead of being shown as current.
        conn.execute(
            'DELETE FROM simulation_runs WHERE user_id = ? AND network_id = ?',
            (user_id, network['id']),
        )

        for device in devices:
            device_name = _clean_text(device.get('name'), 'Device name')
            clean_type = normalize_device_type(device.get('device_type'))
            clean_vendor = normalize_vendor(device.get('vendor'))
            clean_ip = normalize_ip_address(device.get('ip_address'))
            status = _clean_text(
                device.get('status'), 'Status', maximum=32, required=False
            ) or 'unknown'

            cursor = conn.execute(
                '''INSERT INTO devices
                   (user_id, name, device_type, vendor, ip_address, status,
                    last_seen, created_at, network_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (user_id, device_name, clean_type, clean_vendor, clean_ip,
                 status, now, now, network['id']),
            )
            device_id = cursor.lastrowid
            name_to_id[device_name] = device_id

            config_text = (device.get('config_text') or '').strip()
            if config_text:
                conn.execute(
                    '''INSERT INTO device_configs
                       (user_id, device_id, config_text, version, source, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)''',
                    (user_id, device_id, config_text, 1, 'snapshot', now),
                )

        for link in links:
            conn.execute(
                '''INSERT INTO topology_links
                   (user_id, source_device_id, target_device_id, source_interface,
                    target_interface, link_status, network_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (
                    user_id,
                    name_to_id[link['source']],
                    name_to_id[link['target']],
                    link.get('source_interface'),
                    link.get('target_interface'),
                    link.get('link_status') or 'up',
                    network['id'],
                ),
            )

        for device_name, alert_id in alert_links:
            new_device_id = name_to_id.get(device_name)
            if not new_device_id:
                continue
            conn.execute(
                'UPDATE alerts SET device_id = ? WHERE id = ? AND user_id = ?',
                (new_device_id, alert_id, user_id),
            )
            reassigned_alerts += 1

        description = metadata.get('description')
        status = metadata.get('status') or 'active'
        conn.execute(
            '''UPDATE networks
               SET description = ?, status = ?, updated_at = ?
               WHERE id = ? AND user_id = ?''',
            (description, status, now, network['id'], user_id),
        )

    return {
        'network_id': network['id'],
        'network_name': network['name'],
        'device_count': len(devices),
        'link_count': len(links),
        'alerts_reassigned': reassigned_alerts,
    }


# =============================================================================
# ALERTS
# =============================================================================

def create_alert(user_id, device_id, alert_type, severity, message):
    """Create an alert, deduplicating unresolved alerts with same user/device/type/message."""
    # Check for existing unresolved alert with same parameters
    existing = query_db(
        'SELECT id FROM alerts WHERE user_id = ? AND device_id IS ? AND alert_type = ? AND severity = ? AND message = ? AND resolved = 0',
        (user_id, device_id, alert_type, severity, message),
        one=True
    )
    if existing:
        return existing['id']
    conn = sqlite3.connect(DATABASE)
    try:
        cur = conn.execute(
            'INSERT INTO alerts (user_id, device_id, alert_type, severity, message, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (user_id, device_id, alert_type, severity, message, datetime.now().isoformat())
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_user_alerts(user_id, resolved=None):
    if resolved is not None:
        return query_db('SELECT a.*, d.name as device_name FROM alerts a LEFT JOIN devices d ON a.device_id = d.id WHERE a.user_id = ? AND a.resolved = ? ORDER BY a.created_at DESC', (user_id, resolved))
    return query_db('SELECT a.*, d.name as device_name FROM alerts a LEFT JOIN devices d ON a.device_id = d.id WHERE a.user_id = ? ORDER BY a.created_at DESC', (user_id,))


def ensure_alert_metric_columns():
    for col, ddl in (
        ('resolved_at', 'ALTER TABLE alerts ADD COLUMN resolved_at TEXT'),
        ('occurred_at', 'ALTER TABLE alerts ADD COLUMN occurred_at TEXT'),
        ('false_positive', 'ALTER TABLE alerts ADD COLUMN false_positive INTEGER DEFAULT 0'),
        ('reviewed', 'ALTER TABLE alerts ADD COLUMN reviewed INTEGER DEFAULT 0'),
    ):
        try:
            execute_db(ddl)
        except Exception:
            pass


def get_dashboard_metrics(user_id):
    ensure_alert_metric_columns()
    alerts = [dict(row) for row in get_user_alerts(user_id)]
    mttd_values = []
    mttr_values = []
    unresolved = 0
    reviewed = 0
    false_positives = 0
    for a in alerts:
        occurred = a.get('occurred_at') or a.get('created_at')
        detected = a.get('created_at')
        resolved_at = a.get('resolved_at')
        try:
            if occurred and detected:
                mttd_values.append((datetime.fromisoformat(detected) - datetime.fromisoformat(occurred)).total_seconds())
        except Exception:
            pass
        if a.get('resolved'):
            if resolved_at:
                try:
                    mttr_values.append((datetime.fromisoformat(resolved_at) - datetime.fromisoformat(detected)).total_seconds())
                except Exception:
                    pass
        else:
            unresolved += 1
        if a.get('reviewed'):
            reviewed += 1
            if a.get('false_positive'):
                false_positives += 1
    mttd = (sum(mttd_values) / len(mttd_values)) if mttd_values else None
    mttr = (sum(mttr_values) / len(mttr_values)) if mttr_values else None
    fpr = (false_positives / reviewed * 100.0) if reviewed else None
    return {
        'mttd_seconds': mttd,
        'mttr_seconds': mttr,
        'false_positive_rate': fpr,
        'mttd_count': len(mttd_values),
        'mttr_count': len(mttr_values),
        'unresolved_count': unresolved,
        'reviewed_count': reviewed,
        'false_positive_count': false_positives,
    }


def resolve_alert(alert_id, user_id):
    ensure_alert_metric_columns()
    execute_db('UPDATE alerts SET resolved = 1, resolved_at = ? WHERE id = ? AND user_id = ?', (datetime.now().isoformat(), alert_id, user_id))


# =============================================================================
# ADVANCED NETWORK COMMAND VALIDATION (PATTERN MATCHING / BATCH FISH)
# =============================================================================

# Comprehensive vendor-specific command databases
CISCO_COMMANDS = {
    'global': [
        {'pattern': r'^hostname\s+\S+$', 'desc': 'Set device hostname', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^enable\s+secret\s+(5\s+)?\S+$', 'desc': 'Set enable secret password', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^enable\s+password\s+\S+$', 'desc': 'Set enable password (weak, unencrypted)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^no\s+ip\s+domain-lookup$', 'desc': 'Disable DNS lookup', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ip\s+domain-name\s+\S+$', 'desc': 'Set domain name', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ip\s+name-server\s+\d+\.\d+\.\d+\.\d+', 'desc': 'Set DNS server', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^clock\s+timezone\s+\S+', 'desc': 'Set timezone', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ntp\s+server\s+\S+$', 'desc': 'Configure NTP server', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ntp\s+authenticate$', 'desc': 'Enable NTP authentication', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^snmp-server\s+community\s+\S+\s+(RO|RW)$', 'desc': 'Configure SNMP community', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-server\s+community\s+\S+$', 'desc': 'SNMP community missing access level', 'category': 'management', 'severity': 'warning'},
        {'pattern': r'^snmp-server\s+host\s+\d+\.\d+\.\d+\.\d+\s+\S+$', 'desc': 'Configure SNMP trap destination', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^ip\s+route\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Configure static route', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+route\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\S+\s+\d+$', 'desc': 'Configure static route via interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+route\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\d+$', 'desc': 'Configure static route with administrative distance', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+default-gateway\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set default gateway', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+dhcp\s+pool\s+\S+$', 'desc': 'Create DHCP pool', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'DHCP network statement', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^default-router\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'DHCP default router', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^dns-server\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'DHCP DNS server', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^lease\s+\d+$', 'desc': 'DHCP lease duration', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^access-list\s+\d+\s+(permit|deny)\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Standard ACL entry', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^access-list\s+\d+\s+(permit|deny)\s+(tcp|udp|icmp)\s+.+$', 'desc': 'Extended ACL entry', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+access-list\s+(standard|extended)\s+\S+$', 'desc': 'Named ACL', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^line\s+(console|vty|aux)\s+\d+', 'desc': 'Enter line configuration', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^login\s+local$', 'desc': 'Use local authentication', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^login$', 'desc': 'Enable login on line', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^no\s+login$', 'desc': 'Disable login on line (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^transport\s+input\s+(ssh|telnet|all|none)$', 'desc': 'Set transport input protocol', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^transport\s+input\s+telnet$', 'desc': 'Telnet enabled (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^password\s+\S+$', 'desc': 'Set line password', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^username\s+\S+\s+(secret|password)\s+\S+$', 'desc': 'Create local user', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^username\s+\S+\s+privilege\s+\d+\s+(secret|password)\s+\S+$', 'desc': 'Create privileged local user', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^banner\s+(motd|login)\s+#.+#$', 'desc': 'Set banner message', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^service\s+password-encryption$', 'desc': 'Enable password encryption', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^crypto\s+key\s+generate\s+rsa\s+(modulus\s+\d+)?$', 'desc': 'Generate RSA keys for SSH', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+ssh\s+version\s+2$', 'desc': 'Enable SSH version 2', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+ssh\s+version\s+1$', 'desc': 'SSH version 1 (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^ip\s+domain-lookup$', 'desc': 'DNS lookup enabled (may cause delays)', 'category': 'system', 'severity': 'warning'},
        {'pattern': r'^no\s+service\s+tcp-small-servers$', 'desc': 'Disable TCP small servers', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^no\s+service\s+udp-small-servers$', 'desc': 'Disable UDP small servers', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^no\s+ip\s+http\s+server$', 'desc': 'Disable HTTP server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+http\s+server$', 'desc': 'HTTP server enabled (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^ip\s+http\s+secure-server$', 'desc': 'Enable HTTPS server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^logging\s+\S+', 'desc': 'Configure logging', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ip\s+routing$', 'desc': 'Enable IP routing', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^router\s+ospf\s+\d+$', 'desc': 'Enter OSPF process', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^router\s+(rip|eigrp|bgp)\s+\S+$', 'desc': 'Enter routing process', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+area\s+\d+$', 'desc': 'OSPF network statement', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'RIP/EIGRP network statement', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^default-information\s+originate$', 'desc': 'Originate default route', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^redistribute\s+(connected|static|ospf|eigrp|rip)\s*.*$', 'desc': 'Redistribute routes', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+nat\s+(inside|outside)$', 'desc': 'Set NAT interface direction', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^ip\s+nat\s+inside\s+source\s+static\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Static NAT entry', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^ip\s+nat\s+inside\s+source\s+list\s+\d+\s+interface\s+\S+\s+overload$', 'desc': 'PAT configuration', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^access-list\s+\d+\s+permit\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'NAT ACL for PAT', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^version\s+\S+$', 'desc': 'Set config version', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^end$', 'desc': 'End configuration mode', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^exit$', 'desc': 'Exit current mode', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^write\s*(memory)?$|^copy\s+running-config\s+startup-config$', 'desc': 'Save configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ip\s+cef$', 'desc': 'Enable Cisco Express Forwarding', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^no\s+ip\s+cef$', 'desc': 'Disable CEF', 'category': 'routing', 'severity': 'warning'},
        {'pattern': r'^ip\s+tcp\s+keepalive\s+in\s+\d+$', 'desc': 'TCP keepalive', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^router\s+bgp\s+\d+$', 'desc': 'Enter BGP process', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^neighbor\s+\S+\s+remote-as\s+\d+$', 'desc': 'Configure BGP neighbor', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^neighbor\s+\S+\s+password\s+\S+$', 'desc': 'BGP neighbor authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^neighbor\s+\S+\s+description\s+.+$', 'desc': 'BGP neighbor description', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^address-family\s+ipv4$', 'desc': 'Enter IPv4 address family', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^address-family\s+ipv6$', 'desc': 'Enter IPv6 address family', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^exit-address-family$', 'desc': 'Exit address family', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+\s+mask\s+\S+$', 'desc': 'BGP network with mask', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^bgp\s+log-neighbor-changes$', 'desc': 'BGP log neighbor changes', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^no\s+synchronization$', 'desc': 'Disable BGP synchronization', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^area\s+\d+\s+authentication$', 'desc': 'OSPF area authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^area\s+\d+\s+authentication\s+message-digest$', 'desc': 'OSPF MD5 authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^area\s+\d+\s+range\s+\S+$', 'desc': 'OSPF area range', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^passive-interface\s+default$', 'desc': 'OSPF passive interface default', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^passive-interface\s+\S+$', 'desc': 'OSPF passive interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^timers\s+\d+\s+\d+$', 'desc': 'OSPF timers', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^auto-cost\s+reference-bandwidth\s+\d+$', 'desc': 'OSPF auto-cost', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^dot1x\s+system-auth-control$', 'desc': 'Enable 802.1X', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa\s+new-model$', 'desc': 'Enable AAA', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa\s+authentication\s+login\s+default\s+\S+.*$', 'desc': 'AAA login authentication', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa\s+authorization\s+exec\s+default\s+local$', 'desc': 'AAA exec authorization', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa\s+accounting\s+exec\s+default\s+start-stop\s+group\s+\S+$', 'desc': 'AAA accounting', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+inspect\s+name\s+\S+\s+\S+$', 'desc': 'CBAC inspection rule', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^zone\s+security\s+\S+$', 'desc': 'Security zone', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^zone-pair\s+security\s+\S+\s+source\s+\S+\s+destination\s+\S+$', 'desc': 'Zone pair', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^class-map\s+type\s+inspect\s+match-any\s+\S+$', 'desc': 'Inspect class map', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^policy-map\s+type\s+inspect\s+\S+$', 'desc': 'Inspect policy map', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^spanning-tree\s+mode\s+(pvst|rapid-pvst|mst)$', 'desc': 'STP mode', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^spanning-tree\s+vlan\s+\d+\s+priority\s+\d+$', 'desc': 'STP VLAN priority', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+mode\s+(server|client|transparent|off)$', 'desc': 'VTP mode', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+domain\s+\S+$', 'desc': 'VTP domain', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+password\s+\S+$', 'desc': 'VTP password', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+pruning$', 'desc': 'VTP pruning', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+version\s+\d+$', 'desc': 'VTP version', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^cdp\s+run$', 'desc': 'CDP enabled', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^no\s+cdp\s+run$', 'desc': 'CDP disabled', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^cdp\s+timer\s+\d+$', 'desc': 'CDP timer', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^cdp\s+holdtime\s+\d+$', 'desc': 'CDP holdtime', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^lldp\s+run$', 'desc': 'LLDP enabled', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^no\s+lldp\s+run$', 'desc': 'LLDP disabled', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^lldp\s+timer\s+\d+$', 'desc': 'LLDP timer', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^ip\s+dhcp\s+snooping\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+verify\s+source$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+device\s+tracking$', 'desc': 'IP device tracking', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+source-guard\s+.+$', 'desc': 'IP source guard policy', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+name-server\s+\S+(\s+\S+){0,2}$', 'desc': 'Configure DNS servers', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^logging\s+buffered\s+\d+$', 'desc': 'Configure logging buffer', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^logging\s+console$', 'desc': 'Enable console logging', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^logging\s+trap\s+\S+$', 'desc': 'Set logging trap level', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^logging\s+source-interface\s+\S+$', 'desc': 'Set logging source interface', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^clock\s+timezone\s+\S+\s+\S+$', 'desc': 'Set clock timezone with offset', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^snmp-server\s+location\s+.+$', 'desc': 'Set SNMP location', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-server\s+contact\s+.+$', 'desc': 'Set SNMP contact', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-server\s+host\s+\S+\s+\S+$', 'desc': 'Configure SNMP trap host', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^service\s+timestamps\s+(log|debug)\s+datetime(\s+localtime)?$', 'desc': 'Enable configuration timestamps', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ip\s+subnet-zero$', 'desc': 'Allow subnet zero', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+classless$', 'desc': 'Enable classless routing', 'category': 'routing', 'severity': 'verified'},
    ],
    'interface': [
        {'pattern': r'^interface\s+(GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Tunnel|Port-channel)\d+(/\d+)*(\.\d+)?$', 'desc': 'Enter interface configuration', 'category': 'interface', 'severity': 'verified'},
        {'pattern': rf'^interface\s+range\s+{CISCO_INTERFACE_NAME_PATTERN}\s+-\s+{CISCO_INTERFACE_RANGE_END_PATTERN}$', 'desc': 'Enter interface range configuration', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set IP address with mask', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'IP address missing subnet mask', 'category': 'interface', 'severity': 'error'},
        {'pattern': r'^ip\s+address\s+dhcp$', 'desc': 'Interface DHCP client', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^no\s+shutdown$', 'desc': 'Enable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^shutdown$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^description\s+.+$', 'desc': 'Set interface description', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^switchport\s+mode\s+(access|trunk|dynamic\s+(auto|desirable))$', 'desc': 'Set switchport mode', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^switchport\s+access\s+vlan\s+\d+$', 'desc': 'Assign access VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^switchport\s+trunk\s+allowed\s+vlan\s+.+$', 'desc': 'Set trunk allowed VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^switchport\s+trunk\s+encapsulation\s+(dot1q|isl)$', 'desc': 'Set trunk encapsulation', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^switchport\s+nonegotiate$', 'desc': 'Disable DTP', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^switchport\s+port-security$', 'desc': 'Enable port security', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^switchport\s+port-security\s+maximum\s+\d+$', 'desc': 'Set port security max MACs', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^switchport\s+port-security\s+violation\s+(protect|restrict|shutdown)$', 'desc': 'Set port security violation mode', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^switchport\s+port-security\s+mac-address\s+\S+$', 'desc': 'Set sticky MAC address', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+dhcp\s+snooping$', 'desc': 'Enable DHCP snooping', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+dhcp\s+snooping\s+vlan\s+\d+$', 'desc': 'DHCP snooping VLAN', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+arp\s+inspection\s+vlan\s+\d+$', 'desc': 'DAI on VLAN', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^spanning-tree\s+portfast$', 'desc': 'Enable PortFast', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^spanning-tree\s+bpduguard\s+enable$', 'desc': 'Enable BPDU guard', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^channel-group\s+\d+\s+mode\s+(active|passive|desirable|auto|on)$', 'desc': 'Configure EtherChannel', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^standby\s+\d+\s+ip\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Configure HSRP', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^standby\s+\d+\s+(preempt|priority)\s+\d+$', 'desc': 'Configure HSRP priority/preempt', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^duplex\s+(full|half|auto)$', 'desc': 'Set duplex mode', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^speed\s+(10|100|1000|auto)$', 'desc': 'Set interface speed', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+helper-address\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Configure DHCP relay', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+access-group\s+\S+\s+(in|out)$', 'desc': 'Apply ACL to interface', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ipv6\s+address\s+.+$', 'desc': 'IPv6 address', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^mtu\s+\d+$', 'desc': 'Set MTU', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+verify\s+unicast\s+source\s+reachable-via\s+(rx|any)$', 'desc': 'URPF check', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+dhcp\s+snooping\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+verify\s+source$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+(broadcast|multicast|unicast)\s+level\s+\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+action\s+(shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^dot1x\s+port-control\s+(auto|force-authorized|force-unauthorized)$', 'desc': '802.1X port control', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^authentication\s+open$', 'desc': 'Authentication open', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^authentication\s+port-control\s+auto$', 'desc': 'Authentication port control', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^mab$', 'desc': 'MAC authentication bypass', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^service-policy\s+input\s+\S+$', 'desc': 'Input service policy', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^service-policy\s+output\s+\S+$', 'desc': 'Output service policy', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^bandwidth\s+\d+$', 'desc': 'Set interface bandwidth', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+ospf\s+(cost|priority)\s+\d+$', 'desc': 'Set OSPF interface parameter', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+ospf\s+authentication\s+message-digest$', 'desc': 'Enable OSPF MD5 authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ipv6\s+enable$', 'desc': 'Enable IPv6 on interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ipv6\s+nd\s+suppress-ra$', 'desc': 'Suppress IPv6 router advertisements', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^switchport\s+port-security\s+aging\s+time\s+\d+$', 'desc': 'Set port-security aging time', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^spanning-tree\s+guard\s+root$', 'desc': 'Enable STP root guard', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^switchport\s+voice\s+vlan\s+\d+$', 'desc': 'Set voice VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^cdp\s+enable$', 'desc': 'Enable CDP on interface', 'category': 'management', 'severity': 'verified'},
    ],
    'vlan': [
        {'pattern': r'^vlan\s+\d+(?:\s*[-,]\s*\d+)*$', 'desc': 'Create VLAN or VLAN range', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^name\s+\S+$', 'desc': 'Set VLAN name', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^interface\s+Vlan\d+$', 'desc': 'Enter SVI configuration', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^vtp\s+mode\s+(server|client|transparent)$', 'desc': 'VTP mode in VLAN context', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^private-vlan\s+\S+$', 'desc': 'Private VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^state\s+(suspend|active)$', 'desc': 'Set VLAN state', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^private-vlan\s+association\s+\d+\s+\d+$', 'desc': 'Private VLAN association', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^shutdown$', 'desc': 'Shut down VLAN SVI', 'category': 'switching', 'severity': 'verified'},
    ],
    'router': [
        {'pattern': r'^maximum-paths\s+\d+$', 'desc': 'Set maximum paths', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^timers\s+spf\s+\d+\s+\d+$', 'desc': 'Set OSPF SPF timers', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^default-metric\s+\d+$', 'desc': 'Set default metric', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^bgp\s+always-compare-med$', 'desc': 'BGP always compare MED', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^neighbor\s+\S+\s+send-community$', 'desc': 'BGP send community', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^neighbor\s+\S+\s+route-map\s+\S+\s+(in|out)$', 'desc': 'BGP neighbor route-map', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^capability\s+area$', 'desc': 'OSPF capability area', 'category': 'routing', 'severity': 'verified'},
    ],
    'line': [
        {'pattern': r'^login\s+local$', 'desc': 'Local login on line', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^transport\s+input\s+ssh$', 'desc': 'SSH only on line', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^transport\s+output\s+ssh$', 'desc': 'SSH output on line', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^exec-timeout\s+\d+\s+\d+$', 'desc': 'Set line exec timeout', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^privilege\s+level\s+\d+$', 'desc': 'Set line privilege level', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^stopbits\s+\d+$', 'desc': 'Set line stop bits', 'category': 'system', 'severity': 'verified'},
    ],
    'acl': [
        {'pattern': r'^remark\s+.+$', 'desc': 'ACL remark', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^access-list\s+\d+\s+(permit|deny)\s+ip\s+any\s+any$', 'desc': 'ACL IP any rule', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+access-list\s+(extended|standard)\s+\S+$', 'desc': 'Enter named ACL', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^deny\s+ip\s+any\s+any(\s+log)?$', 'desc': 'ACL deny IP any', 'category': 'security', 'severity': 'verified'},
    ],
}

JUNIPER_COMMANDS = {
    'global': [
        {'pattern': r'^set\s+system\s+host-name\s+\S+$', 'desc': 'Set hostname', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+time-zone\s+\S+$', 'desc': 'Set timezone', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+ntp\s+server\s+\S+$', 'desc': 'Configure NTP', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+(ssh|telnet|netconf)\s*$', 'desc': 'Enable service', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\ssh\s+root-login\s+allow$', 'desc': 'SSH root login allowed (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^set\s+system\s+services\ssh\s+protocol-version\s+v2$', 'desc': 'SSH protocol v2', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+snmp\s+community\s+\S+\s+authorization\s+(read-only|read-write)$', 'desc': 'Configure SNMP', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-options\s+static\s+route\s+\S+\s+next-hop\s+\S+$', 'desc': 'Configure static route', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-options\s+static\s+route\s+\S+\s+discard$', 'desc': 'Static route discard', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+interface\s+\S+$', 'desc': 'Configure OSPF', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+$', 'desc': 'Configure BGP', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+firewall\s+family\s+inet\s+filter\s+\S+\s+term\s+\S+\s+from\s+.+$', 'desc': 'Configure firewall filter', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+firewall\s+family\s+inet\s+filter\s+\S+\s+term\s+\S+\s+then\s+(accept|reject|discard)$', 'desc': 'Configure firewall action', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+address\s+\d+\.\d+\.\d+\.\d+/\d+$', 'desc': 'Set interface IP with CIDR', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+description\s+".+"$', 'desc': 'Set interface description', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+ethernet-switching$', 'desc': 'Set interface as Layer 2', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+disable$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+vlans\s+\S+\s+vlan-id\s+\d+$', 'desc': 'Configure VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+vlans\s+\S+\s+interface\s+\S+$', 'desc': 'Assign VLAN to interface', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+vlans\s+\S+\s+l3-interface\s+\S+$', 'desc': 'VLAN L3 interface', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^delete\s+\S+', 'desc': 'Delete configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^commit$', 'desc': 'Commit configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^rollback\s+\d+$', 'desc': 'Rollback configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+vrrp\s+.+$', 'desc': 'VRRP configuration', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+class-of-service\s+.+$', 'desc': 'CoS configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+firewall\s+policer\s+.+$', 'desc': 'Firewall policer', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+firewall\s+family\s+inet\s+filter\s+\S+\s+term\s+\S+$', 'desc': 'Firewall filter term', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+mstp\s+.+$', 'desc': 'MSTP configuration', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+authentication$', 'desc': 'OSPF authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+stub$', 'desc': 'OSPF stub area', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+type\s+(external|internal)$', 'desc': 'BGP group type', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+peer-as\s+\d+$', 'desc': 'BGP peer AS', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+authentication-key\s+\S+$', 'desc': 'BGP authentication key', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-options\s+autonomous-system\s+\d+$', 'desc': 'Autonomous system', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-options\s+router-id\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Router ID', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ldp\s+interface\s+\S+$', 'desc': 'LDP interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+rsvp\s+interface\s+\S+$', 'desc': 'RSVP interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+mpls\s+interface\s+\S+$', 'desc': 'MPLS interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+security\s+zones\s+security-zone\s+\S+$', 'desc': 'Security zone', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+security\s+policies\s+from-zone\s+\S+\s+to-zone\s+\S+\s+policy\s+\S+$', 'desc': 'Security policy', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+switch-options\s+\S+', 'desc': 'Switch options', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+stp\s+.+$', 'desc': 'STP configuration', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+rstp\s+.+$', 'desc': 'RSTP configuration', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+login\s+user\s+\S+\s+class\s+\S+$', 'desc': 'Login user class', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+ssh\s+allow\s+\S+$', 'desc': 'SSH allow', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+netconf\s+ssh$', 'desc': 'Netconf over SSH', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+rest$', 'desc': 'REST API', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+dns\s+\S+$', 'desc': 'DNS service', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+dhcp\s+local-server\s+.+$', 'desc': 'DHCP local server', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+dhcpv6\s+local-server\s+.+$', 'desc': 'DHCPv6 local server', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+ntp\s+authentication\s+key\s+\d+$', 'desc': 'NTP auth key', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+ntp\s+broadcast\s+\S+$', 'desc': 'NTP broadcast', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+syslog\s+file\s+\S+\s+\S+$', 'desc': 'Syslog file', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+syslog\s+host\s+\S+(?:\s+\S+){1,2}$', 'desc': 'Syslog host', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^set\s+system\s+services\s+ftp$', 'desc': 'FTP service', 'category': 'management', 'severity': 'warning'},
        {'pattern': r'^set\s+system\s+services\s+telnet$', 'desc': 'Telnet service (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^set\s+system\s+services\s+web-management\s+http$', 'desc': 'HTTP management (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^set\s+system\s+services\s+web-management\s+https$', 'desc': 'HTTPS management', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+security\s+forwarding-options\s+family\s+inet\s+mpls$', 'desc': 'MPLS forwarding', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-instances\s+\S+\s+instance-type\s+\S+$', 'desc': 'Routing instance type', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-instances\s+\S+\s+interface\s+\S+$', 'desc': 'Routing instance interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-instances\s+\S+\s+route-distinguisher\s+\S+$', 'desc': 'Route distinguisher', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+routing-instances\s+\S+\s+vrf-target\s+\S+$', 'desc': 'VRF target', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+\s+description\s+.+$', 'desc': 'BGP neighbor description', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+\s+peer-as\s+\d+$', 'desc': 'BGP neighbor peer AS', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+\s+authentication-key\s+\S+$', 'desc': 'BGP neighbor auth key', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+interface\s+\S+\s+authentication$', 'desc': 'OSPF interface auth', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+interface\s+\S+\s+authentication-key\s+\S+$', 'desc': 'OSPF interface auth key', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+interface\s+\S+\s+passive$', 'desc': 'OSPF passive interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+nssa$', 'desc': 'OSPF NSSA area', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+area\s+\d+\s+stub\s+no-summaries$', 'desc': 'OSPF stub no summaries', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+ospf\s+traceoptions\s+.+$', 'desc': 'OSPF trace options', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+traceoptions\s+.+$', 'desc': 'BGP trace options', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+import\s+\S+$', 'desc': 'BGP import policy', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+protocols\s+bgp\s+group\s+\S+\s+export\s+\S+$', 'desc': 'BGP export policy', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+policy-options\s+policy-statement\s+\S+\s+term\s+\S+$', 'desc': 'Policy statement term', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+policy-options\s+policy-statement\s+\S+\s+term\s+\S+\s+from\s+.+$', 'desc': 'Policy term from', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+policy-options\s+policy-statement\s+\S+\s+term\s+\S+\s+then\s+.+$', 'desc': 'Policy term then', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+mtu\s+\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+vlan-id\s+\d+$', 'desc': 'Interface VLAN ID', 'category': 'switching', 'severity': 'verified'},
    ],
    'interface': [
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+address\s+\d+\.\d+\.\d+\.\d+/\d+$', 'desc': 'Set interface IP with CIDR', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+description\s+".+"$', 'desc': 'Set interface description', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+ethernet-switching$', 'desc': 'Set interface as Layer 2', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+disable$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+mtu\s+\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+vlan-id\s+\d+$', 'desc': 'Interface VLAN ID', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+filter\s+input\s+\S+$', 'desc': 'Interface input filter', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+filter\s+output\s+\S+$', 'desc': 'Interface output filter', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+vrrp\s+\S+$', 'desc': 'VRRP on interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+vrrp\s+group\s+\d+\s+virtual-address\s+\S+$', 'desc': 'VRRP virtual address', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+vrrp\s+group\s+\d+\s+authentication-type\s+\S+$', 'desc': 'VRRP auth type', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+vrrp\s+group\s+\d+\s+authentication-key\s+\S+$', 'desc': 'VRRP auth key', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+vrrp\s+group\s+\d+\s+priority\s+\d+$', 'desc': 'VRRP priority', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+ethernet-switching\s+vlan\s+members\s+\S+$', 'desc': 'Ethernet switching VLAN members', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+ethernet-switching\s+vlan\s+native\s+\d+$', 'desc': 'Native VLAN', 'category': 'switching', 'severity': 'verified'},
    ],
}

HUAWEI_COMMANDS = {
    'global': [
        {'pattern': r'^sysname\s+\S+$', 'desc': 'Set system name', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^clock\s+timezone\s+\S+', 'desc': 'Set timezone', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ntp\s+server\s+\S+$', 'desc': 'Configure NTP', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+community\s+\S+\s+(read|write)$', 'desc': 'Configure SNMP', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+community\s+\S+$', 'desc': 'SNMP community missing access level', 'category': 'management', 'severity': 'warning'},
        {'pattern': r'^ip\s+route-static\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\S+$', 'desc': 'Configure static route', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+route-static\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\d+$', 'desc': 'Static route with preference', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ospf\s+\d+\s+area\s+\d+$', 'desc': 'Configure OSPF area', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ospf\s+\d+$', 'desc': 'Enter OSPF process', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^vlan\s+\d+$', 'desc': 'Create VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^name\s+\S+$', 'desc': 'Set VLAN name', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^interface\s+\S+$', 'desc': 'Enter interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set IP address', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^return$', 'desc': 'Return to user view', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^quit$', 'desc': 'Exit current view', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^save$', 'desc': 'Save configuration', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^undo\s+shutdown$', 'desc': 'Enable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^shutdown$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^description\s+.+$', 'desc': 'Set description', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^port\s+link-type\s+(access|trunk|hybrid)$', 'desc': 'Set port link type', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+default\s+vlan\s+\d+$', 'desc': 'Assign access VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+trunk\s+allow-pass\s+vlan\s+.+$', 'desc': 'Set trunk allowed VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+trunk\s+allow-pass\s+vlan$', 'desc': 'Missing VLAN list for trunk', 'category': 'switching', 'severity': 'error'},
        {'pattern': r'^port\s+access\s+vlan\s+\d+$', 'desc': 'Set access VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+hybrid\s+tagged\s+vlan\s+.+$', 'desc': 'Hybrid tagged VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+hybrid\s+untagged\s+vlan\s+.+$', 'desc': 'Hybrid untagged VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^ip\s+pool\s+\S+$', 'desc': 'Create DHCP address pool', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'DHCP network', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^gateway-list\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'DHCP gateway list', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^acl\s+number\s+\d+$', 'desc': 'Create ACL', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^rule\s+\d+\s+(permit|deny)\s+source\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'ACL rule', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^local-user\s+\S+$', 'desc': 'Create local user', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^undo\s+telnet\s+server\s+enable$', 'desc': 'Disable Telnet server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^telnet\s+server\s+enable$', 'desc': 'Telnet server enabled (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^ssh\s+server\s+enable$', 'desc': 'Enable SSH server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+http\s+server$', 'desc': 'HTTP server enabled (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^bgp\s+\d+$', 'desc': 'Enter BGP process', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^peer\s+\S+\s+as-number\s+\d+$', 'desc': 'BGP peer AS number', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^peer\s+\S+\s+password\s+\S+$', 'desc': 'BGP peer authentication', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^peer\s+\S+\s+description\s+.+$', 'desc': 'BGP peer description', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^peer\s+\S+\s+connect-interface\s+\S+$', 'desc': 'BGP connect interface', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^address-family\s+ipv4$', 'desc': 'Enter IPv4 address family', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^address-family\s+ipv6$', 'desc': 'Enter IPv6 address family', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^peer\s+\S+\s+enable$', 'desc': 'Enable BGP peer', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^network\s+\d+\.\d+\.\d+\.\d+\s+\d+$', 'desc': 'BGP network with mask length', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^erps\s+ring\s+\d+$', 'desc': 'ERPS ring', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^control-vlan\s+\d+$', 'desc': 'Control VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^protected-instance\s+vlan-group\s+\d+$', 'desc': 'Protected instance', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^rpl\s+.+$', 'desc': 'RPL configuration', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+enable$', 'desc': 'DHCP snooping enable', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+vlan\s+.+$', 'desc': 'DHCP snooping VLAN', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+check\s+arp\s+enable$', 'desc': 'DHCP snooping ARP check', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+trust$', 'desc': 'DHCP snooping trust', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^smart-link\s+group\s+\d+$', 'desc': 'Smart-link group', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+\S+\s+master$', 'desc': 'Smart-link master port', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+\S+\s+slave$', 'desc': 'Smart-link slave port', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^interface\s+eth-trunk\d+$', 'desc': 'Ethernet trunk interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^mode\s+(lacp|static)$', 'desc': 'Link aggregation mode', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^lacp\s+\S+', 'desc': 'LACP configuration', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^stp\s+enable$', 'desc': 'STP enable', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^stp\s+mode\s+(stp|rstp|mstp)$', 'desc': 'STP mode', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^stp\s+root\s+primary$', 'desc': 'STP root primary', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^stp\s+root\s+secondary$', 'desc': 'STP root secondary', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^stp\s+bpduprotection$', 'desc': 'STP BPDU protection', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^stp\s+edged-port\s+enable$', 'desc': 'STP edge port', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^stp\s+loop-protection$', 'desc': 'STP loop protection', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^stp\s+tc-protection$', 'desc': 'STP TC protection', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^stp\s+tc-protection\s+threshold\s+\d+$', 'desc': 'STP TC threshold', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^port\s+protect\s+\S+$', 'desc': 'Port protection', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^port\s+isolate$', 'desc': 'Port isolation', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+(broadcast|multicast|unicast)\s+level\s+\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+action\s+(block|shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+source-guard\s+\S+$', 'desc': 'IP source guard', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^arp\s+snooping\s+enable$', 'desc': 'ARP snooping', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^arp\s+anti-spoofing\s+enable$', 'desc': 'ARP anti-spoofing', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+verify\s+unicast\s+source\s+reachable-via\s+(rx|any)$', 'desc': 'URPF', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^local-user\s+\S+\s+password\s+\S+$', 'desc': 'Local user password', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^local-user\s+\S+\s+privilege\s+\d+$', 'desc': 'Local user privilege', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^authentication-scheme\s+\S+$', 'desc': 'Authentication scheme', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^authorization-scheme\s+\S+$', 'desc': 'Authorization scheme', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^accounting-scheme\s+\S+$', 'desc': 'Accounting scheme', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^domain\s+\S+$', 'desc': 'Domain', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^undo\s+ip\s+http\s+secure-server$', 'desc': 'Disable HTTPS', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ip\s+http\s+secure-server$', 'desc': 'HTTPS server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+community\s+(read|write)\s+\S+$', 'desc': 'Configure SNMP community with access level', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^stelnet\s+server\s+enable$', 'desc': 'Enable STelnet (SSH) server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa$', 'desc': 'Enter AAA view', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^aaa\s+authentication\s+login\s+default\s+\S+$', 'desc': 'AAA login authentication scheme', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^header\s+login\s+information\s+.+$', 'desc': 'Set login banner', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^header\s+shell\s+information\s+.+$', 'desc': 'Set shell banner', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^info-center\s+enable$', 'desc': 'Enable information center', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^info-center\s+loghost\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Configure log host', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^info-center\s+source\s+\S+\s+\S+$', 'desc': 'Configure info-center source', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^info-center\s+timestamp\s+\S+$', 'desc': 'Configure info-center timestamp', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+sys-info\s+version\s+(v1|v2c|v3)$', 'desc': 'Set SNMP version', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+trap\s+enable$', 'desc': 'Enable SNMP traps', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+target-host\s+\S+\s+\S+$', 'desc': 'Configure SNMP trap target', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^ntp-service\s+unicast-server\s+\S+$', 'desc': 'Configure NTP unicast server', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ntp-service\s+source-interface\s+\S+$', 'desc': 'Set NTP source interface', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^dns\s+resolve$', 'desc': 'Enable DNS resolution', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^dns\s+server\s+\S+$', 'desc': 'Configure DNS server', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^domain-name\s+\S+$', 'desc': 'Set domain name', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^ssh\s+user\s+\S+\s+authentication-type\s+\S+$', 'desc': 'SSH user authentication type', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ssh\s+user\s+\S+\s+service-type\s+\S+$', 'desc': 'SSH user service type', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^user-interface\s+maximum-vty\s+\d+$', 'desc': 'Set maximum VTY lines', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^user-interface\s+(vty|console)\s+\d+(\s+\d+)?$', 'desc': 'Configure user interface', 'category': 'system', 'severity': 'verified'},
        {'pattern': r'^protocol\s+inbound\s+\S+$', 'desc': 'Set inbound protocols', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^authentication-mode\s+\S+$', 'desc': 'Set authentication mode', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^local-user\s+\S+\s+service-type\s+\S+$', 'desc': 'Local user service type', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^ftp\s+server\s+enable$', 'desc': 'FTP server enabled (insecure)', 'category': 'security', 'severity': 'warning'},
        {'pattern': r'^undo\s+ftp\s+server\s+enable$', 'desc': 'Disable FTP server', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^arp\s+static\s+\d+\.\d+\.\d+\.\d+\s+\S+\s+\S+$', 'desc': 'Configure static ARP entry', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ospf\s+router-id\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set OSPF router ID', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^bgp\s+router-id\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set BGP router ID', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^ip\s+route-static\s+\S+\s+\S+\s+\S+\s+preference\s+\d+$', 'desc': 'Static route with VPN instance', 'category': 'routing', 'severity': 'verified'},
    ],
    'interface': [
        {'pattern': r'^interface\s+(GigabitEthernet|Ethernet|Vlanif|LoopBack|Tunnel)\d+(/\d+)*(\.\d+)?$', 'desc': 'Enter interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'Set IP address', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^undo\s+shutdown$', 'desc': 'Enable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^shutdown$', 'desc': 'Disable interface', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^description\s+.+$', 'desc': 'Set description', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^port\s+link-type\s+(access|trunk|hybrid)$', 'desc': 'Set port link type', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+default\s+vlan\s+\d+$', 'desc': 'Assign access VLAN', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^port\s+trunk\s+allow-pass\s+vlan\s+.+$', 'desc': 'Set trunk allowed VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+$', 'desc': 'IP address missing subnet mask', 'category': 'interface', 'severity': 'error'},
        {'pattern': r'^ip\s+verify\s+unicast\s+source\s+reachable-via\s+(rx|any)$', 'desc': 'URPF', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^port\s+protect\s+\S+$', 'desc': 'Port protection', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^port\s+isolate$', 'desc': 'Port isolation', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+(broadcast|multicast|unicast)\s+level\s+\S+$', 'desc': 'Storm control', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^storm-control\s+action\s+(block|shutdown|trap)$', 'desc': 'Storm control action', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^duplex\s+(full|half|auto)$', 'desc': 'Duplex mode', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^speed\s+\d+$', 'desc': 'Interface speed', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^mtu\s+\d+$', 'desc': 'Interface MTU', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^flow-stat\s+enable$', 'desc': 'Flow statistics', 'category': 'interface', 'severity': 'verified'},
        {'pattern': r'^snmp-agent\s+trap\s+enable$', 'desc': 'SNMP trap enable', 'category': 'management', 'severity': 'verified'},
        {'pattern': r'^port\s+trunk\s+pvid\s+vlan\s+\d+$', 'desc': 'Set trunk PVID', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^portswitch$', 'desc': 'Switch port to Layer 2', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^ip\s+binding\s+vpn-instance\s+\S+$', 'desc': 'Bind interface to VPN instance', 'category': 'routing', 'severity': 'verified'},
        {'pattern': r'^qos\s+phb\s+af-exp\s+\d+$', 'desc': 'Configure QoS PHB', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^trust\s+dscp$', 'desc': 'Trust DSCP values', 'category': 'services', 'severity': 'verified'},
        {'pattern': r'^stp\s+disable$', 'desc': 'Disable STP on port', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+enable$', 'desc': 'Enable DHCP snooping on port', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^dhcp\s+snooping\s+trust$', 'desc': 'Enable DHCP snooping trust on port', 'category': 'security', 'severity': 'verified'},
        {'pattern': r'^undo\s+port\s+trunk\s+allow-pass\s+vlan\s+.+$', 'desc': 'Remove trunk allowed VLANs', 'category': 'switching', 'severity': 'verified'},
        {'pattern': r'^traffic-figure\s+\S+$', 'desc': 'Configure traffic figure', 'category': 'services', 'severity': 'verified'},
    ],
}

# Common error patterns and auto-fixes
ERROR_FIXES = {
    'cisco': [
        {
            'check': cisco_interface_range_needs_fix,
            'error': 'Interface range syntax requires spaces around the dash',
            'fix': normalize_cisco_interface_range,
            'severity': 'error',
            'vendor': 'cisco',
            'rule_id': 'cisco-if-range-spacing',
            'category': 'syntax',
            'risk': 'low',
        },
        {
            'check': lambda line: bool(re.match(r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+$', line)),
            'error': 'IP address missing subnet mask - please provide the subnet mask',
            'fix': None,
            'severity': 'error',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^interface\s+\S+$', line)) and not re.match(r'^interface\s+(GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Tunnel|Port-channel)', line),
            'error': None,
            'fix': None,
            'severity': 'unverified',
            'vendor': 'cisco',
            'context_check': True,
        },
        {
            'check': lambda line: bool(re.match(r'^router\s+ospf\s+\d+$', line)),
            'error': None,
            'fix': None,
            'severity': 'info',
            'vendor': 'cisco',
            'context_check': True,
        },
        {
            'check': lambda line: bool(re.match(r'^access-list\s+\d+\s+(permit|deny)\s+\d+\.\d+\.\d+\.\d+$', line)),
            'error': 'ACL missing wildcard mask - please provide the source wildcard mask',
            'fix': None,
            'severity': 'error',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^snmp-server\s+community\s+\S+$', line)),
            'error': 'SNMP community missing access level - please specify RO or RW',
            'fix': None,
            'severity': 'warning',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^standby\s+\d+\s+ip\s*$', line)),
            'error': 'HSRP missing virtual IP address - please provide the virtual IP',
            'fix': None,
            'severity': 'error',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^channel-group\s+\d+$', line)),
            'error': 'EtherChannel missing mode - please specify active/passive/desirable/auto/on',
            'fix': None,
            'severity': 'error',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^switchport\s+trunk\s+allowed\s+vlan$', line)),
            'error': 'Missing VLAN list for trunk - please specify allowed VLANs',
            'fix': None,
            'severity': 'error',
            'vendor': 'cisco',
        },
        {
            'check': lambda line: bool(re.match(r'^ip\s+dhcp\s+pool\s+\S+$', line)),
            'error': None,
            'fix': None,
            'severity': 'info',
            'vendor': 'cisco',
            'context_check': True,
        },
        {
            'check': lambda line: bool(re.match(r'^login$', line)) and line.strip() == 'login',
            'error': None,
            'fix': None,
            'severity': 'info',
            'vendor': 'cisco',
            'context_check': True,
        },
        {
            'check': lambda line: bool(re.match(r'^password\s+\S+$', line)) and line.strip().startswith('password '),
            'error': None,
            'fix': None,
            'severity': 'warning',
            'vendor': 'cisco',
            'context_check': True,
        },
    ],
    'juniper': [
        {
            'check': lambda line: bool(re.match(r'^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+inet\s+address\s+\d+\.\d+\.\d+\.\d+$', line)),
            'error': 'IP address missing CIDR prefix length - please specify the prefix (e.g. /24)',
            'fix': None,
            'severity': 'error',
            'vendor': 'juniper',
        },
        {
            'check': lambda line: bool(re.match(r'^set\s+snmp\s+community\s+\S+$', line)),
            'error': 'SNMP community missing authorization - please specify read-only or read-write',
            'fix': None,
            'severity': 'warning',
            'vendor': 'juniper',
        },
        {
            'check': lambda line: bool(re.match(r'^set\s+system\s+services\ssh\s+root-login\s+allow$', line)),
            'error': None,
            'fix': None,
            'severity': 'warning',
            'vendor': 'juniper',
            'context_check': True,
        },
    ],
    'huawei': [
        {
            'check': lambda line: bool(re.match(r'^ip\s+address\s+\d+\.\d+\.\d+\.\d+$', line)),
            'error': 'IP address missing subnet mask - please provide the subnet mask',
            'fix': None,
            'severity': 'error',
            'vendor': 'huawei',
        },
        {
            'check': lambda line: bool(re.match(r'^port\s+trunk\s+allow-pass\s+vlan$', line)),
            'error': 'Missing VLAN list for trunk - please specify allowed VLANs',
            'fix': None,
            'severity': 'error',
            'vendor': 'huawei',
        },
        {
            'check': lambda line: bool(re.match(r'^port\s+trunk\s+allow-pass\s+vlan\s+.+', line)) and not re.search(r'\d+', line),
            'error': 'Missing VLAN list for trunk',
            'fix': None,
            'severity': 'error',
            'vendor': 'huawei',
        },
        {
            'check': lambda line: bool(re.match(r'^snmp-agent\s+community\s+\S+$', line)),
            'error': 'SNMP community missing access level - please specify read or write',
            'fix': None,
            'severity': 'warning',
            'vendor': 'huawei',
        },
    ],
}


def detect_vendor(config_text):
    """Auto-detect the vendor based on config syntax.

    Scores vendor-specific keywords and returns the vendor with the highest
    score. Returns 'cisco' as default when no vendor-specific syntax is found.
    Never returns 'auto' — always returns a concrete vendor name.
    """
    lines = [l.strip() for l in config_text.splitlines() if l.strip()]

    juniper_score = 0
    cisco_score = 0
    huawei_score = 0

    for line in lines:
        # Juniper indicators (high confidence)
        if line.startswith('set '):
            juniper_score += 3
        if line.startswith('delete '):
            juniper_score += 3
        if 'commit' in line:
            juniper_score += 3
        if re.match(r'^set\s+system\s+host-name', line):
            juniper_score += 4
        if re.match(r'^set\s+interfaces', line):
            juniper_score += 3
        if re.match(r'^set\s+routing-options', line):
            juniper_score += 3
        if re.match(r'^set\s+protocols\s+ospf', line):
            juniper_score += 3
        if re.match(r'^set\s+firewall', line):
            juniper_score += 3

        # Huawei indicators
        if line.startswith('sysname '):
            huawei_score += 4
        if line.startswith('undo '):
            huawei_score += 3
        if line == 'return' or line == 'quit' or line == 'save':
            huawei_score += 3
        if re.match(r'^interface\s+(GigabitEthernet|Ethernet|Vlanif|LoopBack|Tunnel)', line):
            huawei_score += 2
        if re.match(r'^ospf\s+\d+\s+area', line):
            huawei_score += 3
        if re.match(r'^ip\s+route-static', line):
            huawei_score += 3
        if 'Vlanif' in line:
            huawei_score += 3
        if re.match(r'^port\s+(link-type|default|trunk|access)', line):
            huawei_score += 3
        if 'snmp-agent' in line:
            huawei_score += 2
        if line.startswith('acl number') or line.startswith('acl '):
            huawei_score += 2
        if line.startswith('ip pool'):
            huawei_score += 2
        if line.startswith('telnet server enable') or line.startswith('ssh server enable'):
            huawei_score += 2
        if re.match(r'^bgp\s+\d+', line):
            huawei_score += 3
        if re.match(r'^smart-link\s+', line):
            huawei_score += 4
        if re.match(r'^erps\s+', line):
            huawei_score += 4
        if re.match(r'^dhcp\s+snooping', line):
            huawei_score += 4
        if line.startswith('stelnet ') or line.startswith('header login') or line.startswith('info-center '):
            huawei_score += 3
        if re.match(r'^aaa\s+authentication\s+login\s+default', line):
            huawei_score += 3
        if re.match(r'^peer\s+\S+\s+as-number', line):
            huawei_score += 3

        # Cisco indicators
        if line.startswith('hostname '):
            cisco_score += 4
        if re.match(r'^interface\s+(GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Tunnel|Port-channel)', line):
            cisco_score += 2
        if re.match(r'^router\s+ospf', line):
            cisco_score += 3
        if re.match(r'^spanning-tree', line) or re.match(r'^switchport', line):
            cisco_score += 3
        if re.match(r'^ip\s+(route|nat|dhcp|ssh|http)', line):
            cisco_score += 2
        if 'snmp-server' in line:
            cisco_score += 2
        if re.match(r'^enable\s+(secret|password)', line):
            cisco_score += 4
        if re.match(r'^username\s+\S+\s+(secret|password)', line):
            cisco_score += 3
        if re.match(r'^line\s+(console|vty|aux)', line):
            cisco_score += 3
        if re.match(r'^no\s+ip\s+domain-lookup', line):
            cisco_score += 3
        if re.match(r'^ip\s+ssh\s+version', line):
            cisco_score += 3
        if re.match(r'^access-list\s+\d+', line):
            cisco_score += 2
        if line == 'end' or line == 'exit' or line == 'write memory':
            cisco_score += 1

    scores = {'cisco': cisco_score, 'juniper': juniper_score, 'huawei': huawei_score}
    best = max(scores, key=scores.get)
    if scores[best] == 0:
        return 'cisco'  # default fallback
    return best


def validate_ip_address(ip_str):
    """Validate an IP address string."""
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def validate_subnet_mask(mask_str):
    """Validate a subnet mask."""
    try:
        ipaddress.IPv4Address(mask_str)
        # Check if it's a valid subnet mask
        mask_int = int(ipaddress.IPv4Address(mask_str))
        if mask_int == 0:
            return True
        # Check contiguous bits
        binary = bin(mask_int)[2:].zfill(32)
        if '01' in binary:
            return False
        return True
    except ValueError:
        return False


def validate_cidr(cidr_str):
    """Validate CIDR notation (e.g., /24)."""
    try:
        if '/' not in cidr_str:
            return False
        ipaddress.ip_network(cidr_str, strict=False)
        return True
    except ValueError:
        return False


def parse_network_config(text, vendor='auto'):
    """
    Context-aware network configuration parser.

    Parses commands according to vendor, configuration mode, parent sections,
    and command hierarchy. Does not validate every line as an independent
    global command.

    Whitespace is normalized before syntax comparison (leading/trailing spaces
    stripped, repeated internal spaces collapsed) without changing the original
    saved configuration.

    Severity classification per line:
      - verified:  Recognized command that passes all applicable checks.
      - warning:   Real concern but configuration may still be valid.
      - unverified: Engine lacks enough knowledge to confirm validity.
                    NOT an error — must not block creation.
      - error:     Demonstratedly invalid, malformed, or unsafe under a known rule.
    """
    # Split into original lines (preserve exact text for database storage)
    raw_lines = text.splitlines()

    def normalize(line):
        """Collapse repeated whitespace, strip leading/trailing."""
        return ' '.join(line.split())

    errors = []
    warnings = []
    unverified_commands = []
    suggestions = []
    ready_lines = []
    valid_lines = []
    context_stack = []  # Stack of (context_type, context_name, line_num)

    # Auto-detect vendor(s). Multi-vendor detection must run BEFORE the
    # vendor is collapsed to a single concrete vendor, otherwise the
    # multi-vendor branch below can never trigger.
    requested_vendor = vendor
    vendors_detected = set()
    if requested_vendor == 'auto':
        for raw in raw_lines:
            norm = normalize(raw)
            if norm.startswith('set '):
                vendors_detected.add('juniper')
            if norm.startswith('sysname '):
                vendors_detected.add('huawei')
            if norm.startswith('undo '):
                vendors_detected.add('huawei')
            if re.match(r'^(hostname|router\s+ospf|switchport|spanning-tree)\s', norm):
                vendors_detected.add('cisco')
            if norm.startswith('snmp-server'):
                vendors_detected.add('cisco')
            if norm.startswith('snmp-agent'):
                vendors_detected.add('huawei')
            if re.match(r'^(smart-link|erps|dhcp\s+snooping)', norm):
                vendors_detected.add('huawei')
        vendor = detect_vendor(text)

    # For multi-vendor support, merge all command databases
    use_multi_vendor = requested_vendor == 'auto' and len(vendors_detected) > 1

    # Select command database
    if use_multi_vendor:
        cmd_db = {}
        for section in set(list(CISCO_COMMANDS.keys()) + list(JUNIPER_COMMANDS.keys()) + list(HUAWEI_COMMANDS.keys())):
            cmd_db[section] = CISCO_COMMANDS.get(section, []) + JUNIPER_COMMANDS.get(section, []) + HUAWEI_COMMANDS.get(section, [])
        error_db = ERROR_FIXES.get('cisco', []) + ERROR_FIXES.get('juniper', []) + ERROR_FIXES.get('huawei', [])
    elif vendor == 'juniper':
        cmd_db = JUNIPER_COMMANDS
        error_db = ERROR_FIXES.get('juniper', [])
    elif vendor == 'huawei':
        cmd_db = HUAWEI_COMMANDS
        error_db = ERROR_FIXES.get('huawei', [])
    else:
        cmd_db = CISCO_COMMANDS
        error_db = ERROR_FIXES.get('cisco', [])

    # Sections that are valid in each configuration context
    CONTEXT_SECTIONS = {
        'cisco': {
            'global': ['global'],
            'interface': ['interface'],
            'router-ospf': ['router'],
            'router-other': ['router'],
            'line': ['line'],
            'vlan': ['vlan'],
            'dhcp-pool': ['global'],
            'acl': ['global'],
        },
        'juniper': {
            'global': ['global', 'interface'],
        },
        'huawei': {
            'global': ['global'],
            'interface': ['interface'],
            'vlan': ['global'],
        },
    }

    def current_context():
        if not context_stack:
            return 'global'
        return context_stack[-1][0]

    for i, raw_line in enumerate(raw_lines):
        line_num = i + 1
        line = normalize(raw_line)

        # Skip blank lines
        if not line:
            ready_lines.append(raw_line)
            valid_lines.append({
                'line': raw_line, 'norm': line, 'num': line_num, 'valid': True,
                'category': 'blank', 'severity': 'verified',
                'errors': [], 'warnings': [], 'unverified': [], 'fixes': [],
            })
            continue

        # Skip comments
        if line.startswith('!') or line.startswith('#') or line.startswith('//'):
            ready_lines.append(raw_line)
            valid_lines.append({
                'line': raw_line, 'norm': line, 'num': line_num, 'valid': True,
                'category': 'comment', 'severity': 'verified',
                'errors': [], 'warnings': [], 'unverified': [], 'fixes': [],
            })
            continue

        is_valid = False
        is_error = False
        line_errors = []
        line_warnings = []
        line_unverified = []
        line_fixes = []
        line_fix_metas = []
        line_severity = 'verified'

        _transformed_line, _fix_meta = _syntax_autofixes(line)
        if _transformed_line != line:
            line = _transformed_line
            line_fixes.append(line)
            if _fix_meta:
                line_fix_metas.append(_fix_meta)

        if use_multi_vendor and (
            re.match(r'^(hostname|sysname)\s+', line, re.IGNORECASE)
            or line.lower().startswith('set system host-name ')
        ):
            context_stack.clear()

        # === Context transitions ===

        if vendor == 'cisco' or use_multi_vendor:
            # interface <name> -> enter interface context
            m = re.match(r'^interface\s+(\S+)', line, re.IGNORECASE)
            if m:
                context_stack.append(('interface', m.group(1), line_num))
                is_valid = True
                line_severity = 'verified'
            # exit -> pop one context level
            elif line.strip().lower() == 'exit':
                if context_stack:
                    context_stack.pop()
                is_valid = True
                line_severity = 'verified'
            # end -> return to global
            elif line.strip().lower() == 'end':
                context_stack.clear()
                is_valid = True
                line_severity = 'verified'
            # router ospf <id> -> enter router-ospf context
            elif re.match(r'^router\s+ospf\s+\d+', line, re.IGNORECASE):
                m = re.match(r'^router\s+ospf\s+(\d+)', line, re.IGNORECASE)
                context_stack.append(('router-ospf', m.group(1), line_num))
                is_valid = True
                line_severity = 'verified'
            # bare ospf <id> (Huawei style) -> enter router-ospf context
            elif re.match(r'^ospf\s+\d+\s*$', line, re.IGNORECASE):
                m = re.match(r'^ospf\s+(\d+)', line, re.IGNORECASE)
                context_stack.append(('router-ospf', m.group(1), line_num))
                is_valid = True
                line_severity = 'verified'
            # bare bgp <asn> (Huawei style) -> enter router-other context
            elif re.match(r'^bgp\s+\d+\s*$', line, re.IGNORECASE):
                context_stack.append(('router-other', line, line_num))
                is_valid = True
                line_severity = 'verified'
            # router <rip|eigrp|bgp> -> enter router-other context
            elif re.match(r'^router\s+(rip|eigrp|bgp)\s+', line, re.IGNORECASE):
                m = re.match(r'^router\s+(rip|eigrp|bgp)\s+(\S+)', line, re.IGNORECASE)
                context_stack.append(('router-other', m.group(1) + ' ' + m.group(2), line_num))
                is_valid = True
                line_severity = 'verified'
            # line <type> <num> -> enter line context
            elif re.match(r'^line\s+(console|vty|aux)\s+\d+', line, re.IGNORECASE):
                m = re.match(r'^line\s+(console|vty|aux)\s+(\d+)', line, re.IGNORECASE)
                context_stack.append(('line', m.group(1) + ' ' + m.group(2), line_num))
                is_valid = True
                line_severity = 'verified'
            # vlan <id> -> enter vlan context
            elif re.match(r'^vlan\s+\d+', line, re.IGNORECASE):
                m = re.match(r'^vlan\s+(\d+)', line, re.IGNORECASE)
                context_stack.append(('vlan', m.group(1), line_num))
                is_valid = True
                line_severity = 'verified'
            # ip dhcp pool <name> -> enter dhcp-pool context
            elif re.match(r'^ip\s+dhcp\s+pool\s+\S+', line, re.IGNORECASE):
                m = re.match(r'^ip\s+dhcp\s+pool\s+(\S+)', line, re.IGNORECASE)
                context_stack.append(('dhcp-pool', m.group(1), line_num))
                is_valid = True
                line_severity = 'verified'
            # access-list / ip access-list -> enter acl context
            elif re.match(r'^access-list\s+\d+', line, re.IGNORECASE) or re.match(r'^ip\s+access-list\s+', line, re.IGNORECASE):
                context_stack.append(('acl', line.split()[0], line_num))
                is_valid = True
                line_severity = 'verified'

        # Huawei view transitions (single-vendor Huawei configs)
        if vendor == 'huawei' and not use_multi_vendor:
            lower_line = line.lower()
            if re.match(r'^interface\s+\S+', lower_line):
                context_stack.append(('interface', line.split()[1], line_num))
                is_valid = True
                line_severity = 'verified'
            elif lower_line == 'return':
                context_stack.clear()
                is_valid = True
                line_severity = 'verified'
            elif lower_line == 'quit':
                if context_stack:
                    context_stack.pop()
                is_valid = True
                line_severity = 'verified'
            elif re.match(r'^ospf\s+\d+', lower_line):
                context_stack.append(('router-ospf', line.split()[1], line_num))
                is_valid = True
                line_severity = 'verified'
            elif re.match(r'^bgp\s+\d+', lower_line):
                context_stack.append(('router-other', line, line_num))
                is_valid = True
                line_severity = 'verified'
            elif re.match(r'^vlan\s+\d+', lower_line):
                context_stack.append(('vlan', line.split()[1], line_num))
                is_valid = True
                line_severity = 'verified'

        # === Validate command against current context ===
        for section, commands in cmd_db.items():
            if not use_multi_vendor:
                allowed_sections = CONTEXT_SECTIONS.get(vendor, {}).get(current_context(), ['global'])
                if section not in allowed_sections and section != 'global':
                    continue

            for cmd in commands:
                if re.match(cmd['pattern'], line, re.IGNORECASE):
                    cmd_category = cmd.get('category', 'unknown')

                    # Interface commands only valid in interface context
                    if cmd_category == 'interface' and current_context() not in ('interface',):
                        if not line.lower().startswith(('interface ', 'set interfaces ')):
                            line_unverified.append('Command "' + line + '" outside interface context (line ' + str(line_num) + ')')
                            line_severity = 'unverified'
                            break

                    # Routing commands only valid in routing context
                    if cmd_category == 'routing' and current_context() not in ('router-ospf', 'router-other', 'global'):
                        if not line.lower().startswith(('router ', 'ip route', 'ip default-gateway')):
                            line_unverified.append('Routing command "' + line + '" outside routing context (line ' + str(line_num) + ')')
                            line_severity = 'unverified'
                            break

                    cmd_severity = cmd.get('severity', 'verified')
                    if cmd_severity == 'error' and cmd.get('desc'):
                        line_errors.append(cmd.get('desc', 'Syntax error'))
                        line_severity = 'error'
                        is_error = True
                    elif cmd_severity == 'warning':
                        line_warnings.append(cmd.get('desc', 'Warning'))
                        if line_severity == 'verified':
                            line_severity = 'warning'
                    elif cmd_severity == 'unverified':
                        line_unverified.append(cmd.get('desc', 'Unverified'))
                        if line_severity == 'verified':
                            line_severity = 'unverified'
                    is_valid = True
                    break
            if is_valid or line_severity == 'error':
                break

        # Additional contextual validations for Cisco IP address/subnet
        if (vendor == 'cisco' or use_multi_vendor) and line_severity != 'error':
            ip_match = re.search(r'ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
            if ip_match:
                ip, mask = ip_match.group(1), ip_match.group(2)
                if not validate_ip_address(ip):
                    line_errors.append('Invalid IP address: ' + ip)
                    line_severity = 'error'
                    is_error = True
                if not validate_subnet_mask(mask):
                    line_errors.append('Invalid subnet mask: ' + mask)
                    line_severity = 'error'
                    is_error = True

            net_match = re.match(r'^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
            if net_match:
                ip, wc = net_match.group(1), net_match.group(2)
                if not validate_ip_address(ip):
                    line_errors.append('Invalid network address: ' + ip)
                    line_severity = 'error'
                    is_error = True

        # Additional contextual validations for Juniper CIDR
        if (vendor == 'juniper' or use_multi_vendor) and line_severity != 'error':
            cidr_match = re.search(r'address\s+(\d+\.\d+\.\d+\.\d+/\d+)', line)
            if cidr_match:
                cidr = cidr_match.group(1)
                if not validate_cidr(cidr):
                    line_warnings.append('Invalid CIDR notation: ' + cidr)
                    if line_severity == 'verified':
                        line_severity = 'warning'

        # Additional contextual validations for Huawei IP address
        if (vendor == 'huawei' or use_multi_vendor) and line_severity != 'error':
            ip_match = re.search(r'ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
            if ip_match:
                ip, mask = ip_match.group(1), ip_match.group(2)
                if not validate_ip_address(ip):
                    line_errors.append('Invalid IP address: ' + ip)
                    line_severity = 'error'
                    is_error = True

        # Check against error/fix database (skip if already errored from pattern match)
        if not is_error:
            for fix_rule in error_db:
                if fix_rule.get('vendor') and fix_rule['vendor'] not in (vendor, None):
                    if not use_multi_vendor:
                        continue
                if fix_rule['check'](line):
                    if fix_rule['error']:
                        if fix_rule['severity'] == 'error':
                            line_errors.append(fix_rule['error'])
                            line_severity = 'error'
                            is_error = True
                        elif fix_rule['severity'] == 'warning':
                            line_warnings.append(fix_rule['error'])
                            if line_severity == 'verified':
                                line_severity = 'warning'
                        elif fix_rule['severity'] == 'unverified':
                            line_unverified.append(fix_rule['error'])
                            if line_severity == 'verified':
                                line_severity = 'unverified'
                    if fix_rule['fix']:
                        line_fixes.append(fix_rule['fix'](line))
                        if fix_rule.get('rule_id'):
                            line_fix_metas.append({
                                'rule_id': fix_rule.get('rule_id'),
                                'category': fix_rule.get('category', 'syntax'),
                                'risk': fix_rule.get('risk', 'low'),
                            })

        # If not recognized at all → unverified (NOT an error)
        if not is_valid and not is_error and not line_warnings and not line_unverified:
            partial_match = None
            for section, commands in cmd_db.items():
                for cmd in commands:
                    cmd_start = cmd['pattern'][:20].replace(r'^', '').replace(r'\s+', ' ')
                    if line[:20].lower().startswith(cmd_start[:20].lower()):
                        partial_match = cmd['desc']
                        break
                if partial_match:
                    break

            line_unverified.append('Unverified command (line ' + str(line_num) + '): ' + line)
            line_severity = 'unverified'
            if partial_match:
                line_fixes.append('# Did you mean: ' + partial_match + '?')
            else:
                line_fixes.append('# Check syntax for: ' + line)

        # Build result for this line
        line_result = {
            'line': raw_line,
            'norm': line,
            'num': line_num,
            'valid': not is_error,
            'category': 'unknown',
            'severity': line_severity,
            'context': current_context(),
            'errors': line_errors,
            'warnings': line_warnings,
            'unverified': line_unverified,
            'fixes': line_fixes,
            'fix_meta': line_fix_metas,
        }

        # Determine category
        for section, commands in cmd_db.items():
            for cmd in commands:
                if re.match(cmd['pattern'], line, re.IGNORECASE):
                    line_result['category'] = cmd.get('category', 'unknown')
                    break

        valid_lines.append(line_result)

        # Add actual fixes to the output config; explanatory hints stay out of configs.
        actual_fix = next((fix for fix in line_fixes if not fix.startswith('#')), None)
        if actual_fix:
            ready_lines.append(actual_fix)
        else:
            ready_lines.append(raw_line)

        errors.extend(['Line ' + str(line_num) + ': ' + e for e in line_errors])
        warnings.extend(['Line ' + str(line_num) + ': ' + w for w in line_warnings])
        unverified_commands.extend(['Line ' + str(line_num) + ': ' + u for u in line_unverified])
        suggestions.extend([fix for fix in line_fixes if not fix.startswith('#')])

    # Build analysis summary
    total = len([l for l in raw_lines if l.strip()])
    error_count = len(errors)
    warning_count = len(warnings)
    unverified_count = len(unverified_commands)

    if error_count == 0 and warning_count == 0 and unverified_count == 0:
        analysis = 'All ' + str(total) + ' command(s) are valid. Configuration is ready to apply to device.'
    elif error_count > 0:
        analysis = 'Found ' + str(error_count) + ' error(s) and ' + str(warning_count) + ' warning(s) in ' + str(total) + ' command(s). Fix errors before applying.'
    elif unverified_count > 0 and warning_count == 0:
        analysis = 'Found ' + str(unverified_count) + ' unverified command(s) in ' + str(total) + ' command(s). These are preserved as-is and will not block creation.'
    else:
        analysis = 'Found ' + str(warning_count) + ' warning(s) and ' + str(unverified_count) + ' unverified command(s) in ' + str(total) + ' command(s). Review before applying.'

    # Build ready-to-apply config (preserve original text)
    ready_config = chr(10).join(ready_lines)

    # Build corrected config (with fixes applied)
    corrected_lines = []
    for vl in valid_lines:
        if vl['fixes']:
            for fix in vl['fixes']:
                if not fix.startswith('#'):
                    corrected_lines.append(fix)
                    break
            else:
                corrected_lines.append(vl['line'])
        else:
            corrected_lines.append(vl['line'])
    corrected_config = chr(10).join(corrected_lines)

    return {
        'lines': [l for l in raw_lines if l.strip()],
        'total_lines': total,
        'vendor': vendor,
        'multi_vendor': use_multi_vendor,
        'errors': errors,
        'warnings': warnings,
        'unverified': unverified_commands,
        'suggestions': suggestions,
        'ready': ready_config,
        'corrected': corrected_config,
        'analysis': analysis,
        'error_count': error_count,
        'warning_count': warning_count,
        'unverified_count': unverified_count,
        'valid_lines': valid_lines,
        'line_details': valid_lines,
    }


def compute_config_hash(config_text):
    """Compute a SHA-256 hash of configuration text after normalizing whitespace.

    Normalization strips leading/trailing whitespace and collapses repeated
    internal whitespace (spaces and tabs) on each line. Line endings are
    normalized to LF. Only harmless formatting differences are normalized;
    actual configuration changes produce a different hash.
    """
    if not config_text:
        return hashlib.sha256(b'').hexdigest()
    normalized = config_text.replace('\r\n', '\n').replace('\r', '\n')
    lines = []
    for line in normalized.split('\n'):
        lines.append(' '.join(line.split()))
    normalized = '\n'.join(lines).rstrip('\n')
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


def summarize_config_risk(result):
    """Turn parser output into a small operational risk summary.

    States:
      - blocked:  Confirmed errors exist — creation must be rejected.
      - warning:  Real concerns exist, but creation is allowed.
      - unverified: Only unverified commands (unknown to engine) —
                    creation is allowed with advisory notice.
      - safe:     No issues found.
    """
    error_count = int(result.get('error_count', 0))
    warning_count = int(result.get('warning_count', 0))
    unverified_count = int(result.get('unverified_count', 0))
    total_lines = int(result.get('total_lines', 0))
    risk_score = min(100, error_count * 35 + warning_count * 12 + unverified_count * 4)
    safety_score = max(0, 100 - risk_score)
    line_details = result.get('line_details') or []
    lines_with_errors = sum(1 for line in line_details if line.get('errors'))
    lines_with_warnings = sum(
        1 for line in line_details
        if line.get('warnings') and not line.get('errors')
    )
    lines_with_unverified = sum(
        1 for line in line_details
        if line.get('unverified') and not line.get('errors') and not line.get('warnings')
    )
    accepted_lines = max(0, total_lines - lines_with_errors)

    if error_count:
        state = 'blocked'
        label = 'Blocked'
        message = 'Fix blocking errors before lab testing or deployment.'
        can_lab_test = False
    elif warning_count:
        state = 'warning'
        label = 'Warning'
        message = 'Review warnings and suggested fixes before continuing.'
        can_lab_test = True
    elif unverified_count:
        state = 'unverified'
        label = 'Unverified'
        message = (
            f'{unverified_count} command(s) are not recognized by the engine. '
            'They are preserved as-is and will not block creation.'
        )
        can_lab_test = True
    else:
        state = 'safe'
        label = 'Safe'
        message = 'No blocking issues found. Review the diff and snapshot before testing.'
        can_lab_test = True

    return {
        'state': state,
        'label': label,
        'score': safety_score,
        'risk_score': risk_score,
        'total_lines': total_lines,
        'accepted_lines': accepted_lines,
        'lines_with_errors': lines_with_errors,
        'lines_with_warnings': lines_with_warnings,
        'lines_with_unverified': lines_with_unverified,
        'error_count': error_count,
        'warning_count': warning_count,
        'unverified_count': unverified_count,
        'message': message,
        'can_lab_test': can_lab_test,
    }


def _issue_explanation(issue, severity):
    issue_lower = issue.lower()
    if severity == 'unverified':
        return (
            'The engine does not have enough knowledge to confirm whether this command '
            'is valid for the detected vendor. It is preserved as-is and will not block '
            'creation. Verify manually before deploying to a production device.'
        )
    if 'subnet mask' in issue_lower or 'cidr' in issue_lower:
        return 'The device may reject the address or place the interface in the wrong network.'
    if 'unknown or unsupported command' in issue_lower:
        return 'Unsupported syntax should be checked before it is copied into a lab or device.'
    if 'snmp' in issue_lower:
        return 'Management access should be explicit so weak or incomplete monitoring settings do not slip through.'
    if severity == 'error':
        return 'This can block a safe deployment until the command is corrected.'
    if severity == 'warning':
        return 'This is not always blocking, but it deserves review before testing.'
    return 'Review this suggested change before using the corrected configuration.'


def build_fix_review(result):
    """Build reviewable fix items from line-level parser output."""
    review_items = []
    for line in result.get('line_details', []):
        actual_fix = next((fix for fix in line.get('fixes', []) if not fix.startswith('#')), None)
        if not actual_fix or actual_fix == line.get('line'):
            continue

        errors = line.get('errors', [])
        warnings = line.get('warnings', [])
        unverified = line.get('unverified', [])
        severity = line.get('severity', 'verified')
        if errors:
            issue = errors[0]
        elif warnings:
            issue = warnings[0]
        elif unverified:
            issue = unverified[0]
        else:
            severity = 'info'
            issue = 'Suggested syntax correction'

        metas = line.get('fix_meta') or []
        if isinstance(metas, dict):
            metas = [metas]
        fix_meta = metas[0] if metas else {
            'rule_id': 'cisco-if-range-spacing',
            'category': 'syntax',
            'risk': 'low',
        }
        why = _issue_explanation(issue, severity)
        review_items.append({
            'line_number': line.get('num'),
            'severity': severity,
            'issue': issue,
            'why_it_matters': why,
            'reason': why,
            'original_line': line.get('line', ''),
            'suggested_line': actual_fix,
            'rule_id': fix_meta.get('rule_id'),
            'category': fix_meta.get('category', 'syntax'),
            'risk': fix_meta.get('risk', 'low'),
            'fix_meta': dict(fix_meta),
        })
    return review_items


def build_remediation_preview(config_text, vendor='auto', only_line=None):
    """Preview parser-suggested corrections without changing anything.

    Returns the original text, the corrected text, how many lines would
    change, and a line diff. With ``only_line`` only that 1-based line's
    correction is applied. Lines without a deterministic safe correction
    are preserved verbatim — nothing is invented.
    """
    original = config_text or ''
    result = parse_network_config(original, vendor=vendor)
    after_lines = original.splitlines()
    applied = 0
    for line in result.get('line_details', []):
        if only_line is not None and line.get('num') != only_line:
            continue
        fix = next((f for f in line.get('fixes', []) if not f.startswith('#')), None)
        if not fix:
            continue
        index = line.get('num', 0) - 1
        if 0 <= index < len(after_lines) and after_lines[index] != fix:
            after_lines[index] = fix
            applied += 1
    after = '\n'.join(after_lines)
    if original.endswith('\n') and after:
        after += '\n'
    return {
        'before': original,
        'after': after,
        'applied_count': applied,
        'diff': build_config_diff(original, after),
    }


def build_config_diff(original_config, corrected_config):
    """Return a compact line-based diff for template rendering."""
    original_lines = original_config.splitlines()
    corrected_lines = corrected_config.splitlines()
    matcher = difflib.SequenceMatcher(None, original_lines, corrected_lines)
    diff = []

    for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes():
        if tag == 'equal':
            for offset, line in enumerate(original_lines[old_start:old_end]):
                diff.append({
                    'type': 'unchanged',
                    'old_line': old_start + offset + 1,
                    'new_line': new_start + offset + 1,
                    'original': line,
                    'corrected': line,
                })
        elif tag == 'delete':
            for offset, line in enumerate(original_lines[old_start:old_end]):
                diff.append({
                    'type': 'removed',
                    'old_line': old_start + offset + 1,
                    'new_line': None,
                    'original': line,
                    'corrected': '',
                })
        elif tag == 'insert':
            for offset, line in enumerate(corrected_lines[new_start:new_end]):
                diff.append({
                    'type': 'added',
                    'old_line': None,
                    'new_line': new_start + offset + 1,
                    'original': '',
                    'corrected': line,
                })
        elif tag == 'replace':
            old_chunk = original_lines[old_start:old_end]
            new_chunk = corrected_lines[new_start:new_end]
            max_len = max(len(old_chunk), len(new_chunk))
            for offset in range(max_len):
                old_line = old_chunk[offset] if offset < len(old_chunk) else ''
                new_line = new_chunk[offset] if offset < len(new_chunk) else ''
                if old_line and new_line:
                    entry_type = 'changed'
                elif old_line:
                    entry_type = 'removed'
                else:
                    entry_type = 'added'
                diff.append({
                    'type': entry_type,
                    'old_line': old_start + offset + 1 if old_line else None,
                    'new_line': new_start + offset + 1 if new_line else None,
                    'original': old_line,
                    'corrected': new_line,
                })

    return diff


def analyze_security(result, vendor):
    """Vendor-aware security analysis.

    Returns a list of finding dicts with keys:
      severity: confirmed | potential | missing | informational | insufficient_evidence
      category: credentials | management | access_control | interface | layer2 | routing
      title, description, evidence, recommendation, line_number
    """
    findings = []
    line_details = result.get('line_details', [])
    lines = result.get('lines', [])

    # Build a lookup of line number -> line text
    line_map = {}
    for ld in line_details:
        line_map[ld['num']] = ld

    def add_finding(severity, category, title, description, evidence, recommendation, line_num=None):
        findings.append({
            'severity': severity,
            'category': category,
            'title': title,
            'description': description,
            'evidence': evidence,
            'recommendation': recommendation,
            'line_number': line_num,
        })

    # Check each line for security-relevant patterns
    for ld in line_details:
        line = ld['line']
        num = ld['num']
        line_lower = line.lower()

        # === Cisco security checks ===
        if vendor == 'cisco' or result.get('multi_vendor'):
            # Weak enable password (unencrypted)
            if re.match(r'^enable\s+password\s+\S+$', line, re.IGNORECASE):
                add_finding(
                    'potential', 'credentials',
                    'Unencrypted enable password',
                    'enable password uses reversible encryption (type 7), weaker than enable secret.',
                    f'Line {num}: {line}',
                    'Replace with enable secret for MD5-based hashing.',
                    num,
                )
            # Telnet enabled
            if re.match(r'^transport\s+input\s+telnet', line, re.IGNORECASE):
                add_finding(
                    'confirmed', 'management',
                    'Telnet enabled for remote access',
                    'Telnet transmits credentials in cleartext.',
                    f'Line {num}: {line}',
                    'Use transport input ssh only.',
                    num,
                )
            # HTTP server enabled
            if re.match(r'^ip\s+http\s+server$', line, re.IGNORECASE) and 'secure' not in line_lower:
                add_finding(
                    'potential', 'management',
                    'HTTP server enabled',
                    'Unencrypted HTTP management interface exposes the device.',
                    f'Line {num}: {line}',
                    'Disable ip http server; use ip http secure-server instead.',
                    num,
                )
            # No login on line
            if re.match(r'^no\s+login$', line, re.IGNORECASE):
                add_finding(
                    'confirmed', 'access_control',
                    'Login disabled on line',
                    'Line access does not require authentication.',
                    f'Line {num}: {line}',
                    'Enable login local or login authentication.',
                    num,
                )
            # SNMP community with RW
            if re.match(r'^snmp-server\s+community\s+\S+\s+RW$', line, re.IGNORECASE):
                add_finding(
                    'potential', 'access_control',
                    'SNMP read-write community configured',
                    'RW SNMP community allows remote configuration changes.',
                    f'Line {num}: {line}',
                    'Use read-only (RO) unless write access is required.',
                    num,
                )
            # No password encryption
            if re.match(r'^no\s+service\s+password-encryption', line, re.IGNORECASE):
                add_finding(
                    'potential', 'credentials',
                    'Password encryption disabled',
                    'Passwords may be stored in cleartext or weak type 7.',
                    f'Line {num}: {line}',
                    'Enable service password-encryption.',
                    num,
                )

        # === Juniper security checks ===
        if vendor == 'juniper' or result.get('multi_vendor'):
            if re.match(r'^set\s+system\s+services\ssh\s+root-login\s+allow', line, re.IGNORECASE):
                add_finding(
                    'potential', 'access_control',
                    'SSH root login allowed',
                    'Direct root login via SSH increases attack surface.',
                    f'Line {num}: {line}',
                    'Disable root login; use a regular user with su/sudo.',
                    num,
                )

        # === Huawei security checks ===
        if vendor == 'huawei' or result.get('multi_vendor'):
            if re.match(r'^telnet\s+server\s+enable', line, re.IGNORECASE):
                add_finding(
                    'confirmed', 'management',
                    'Telnet server enabled',
                    'Telnet transmits credentials in cleartext.',
                    f'Line {num}: {line}',
                    'Disable Telnet; use SSH instead.',
                    num,
                )
            if re.match(r'^ip\s+http\s+server$', line, re.IGNORECASE):
                add_finding(
                    'potential', 'management',
                    'HTTP server enabled',
                    'Unencrypted HTTP management interface exposes the device.',
                    f'Line {num}: {line}',
                    'Use HTTPS instead.',
                    num,
                )

        # === Cross-vendor checks ===
        # Missing SSH configuration (informational, only if no SSH indicators at all)
        has_ssh = any(
            'ssh' in l.lower() for l in lines
        )
        if not has_ssh and vendor == 'cisco' and any('line' in l.lower() and 'vty' in l.lower() for l in lines):
            add_finding(
                'missing', 'management',
                'No SSH configuration detected',
                'VTY lines exist but no SSH transport or crypto key was found.',
                'No ssh version 2 or crypto key generate rsa found',
                'Configure ip ssh version 2 and generate RSA keys.',
            )

    # Deduplicate findings by (category, title)
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f['category'], f['title'])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    return unique_findings


def generate_device_config(vendor, device_type, hostname, interfaces=None, routing=None):
    """Generate a baseline configuration template for a device."""
    interfaces = interfaces or []
    routing = routing or {}

    if vendor == 'cisco':
        config_lines = [
            f'hostname {hostname}',
            'enable secret class',
            'no ip domain-lookup',
            'service password-encryption',
            'ip routing',
        ]
        for iface in interfaces:
            config_lines.append(f'interface {iface["name"]}')
            if iface.get('ip'):
                config_lines.append(f'ip address {iface["ip"]} {iface.get("mask", "255.255.255.0")}')
            config_lines.append('no shutdown')
            if iface.get('description'):
                config_lines.append(f'description {iface["description"]}')
        if routing.get('ospf'):
            config_lines.append(f'router ospf {routing["ospf"]["process_id"]}')
            for net in routing['ospf'].get('networks', []):
                config_lines.append(f'network {net["network"]} {net["wildcard"]} area {net["area"]}')
        config_lines.append('end')
        config_lines.append('write memory')
        return '\n'.join(config_lines)

    elif vendor == 'juniper':
        config_lines = [f'set system host-name {hostname}']
        for iface in interfaces:
            config_lines.append(f'set interfaces {iface["name"]} unit 0 family inet address {iface["ip"]}/{iface.get("prefix", "24")}')
            if iface.get('description'):
                config_lines.append(f'set interfaces {iface["name"]} unit 0 description "{iface["description"]}"')
        if routing.get('ospf'):
            for net in routing['ospf'].get('networks', []):
                config_lines.append(f'set protocols ospf area {net["area"]} interface {net["interface"]}')
        config_lines.append('commit')
        return '\n'.join(config_lines)

    elif vendor == 'huawei':
        config_lines = [f'sysname {hostname}']
        for iface in interfaces:
            config_lines.append(f'interface {iface["name"]}')
            if iface.get('ip'):
                config_lines.append(f'ip address {iface["ip"]} {iface.get("mask", "255.255.255.0")}')
            config_lines.append('undo shutdown')
            if iface.get('description'):
                config_lines.append(f'description {iface["description"]}')
        if routing.get('ospf'):
            config_lines.append(f'ospf {routing["ospf"]["process_id"]}')
            for net in routing['ospf'].get('networks', []):
                config_lines.append(f'network {net["network"]} {net.get("wildcard", "0.0.0.255")} area {net["area"]}')
        config_lines.append('return')
        config_lines.append('save')
        return '\n'.join(config_lines)
    return '# Unsupported vendor'


# =============================================================================
# AUTOMATION
# =============================================================================

AUTOMATION_MODES = ('disabled', 'semi', 'full')


def get_automation_settings(user_id):
    """Return the automation-related settings for a user."""
    ensure_default_settings(user_id)
    return query_db(
        'SELECT automation_mode, automation_enabled FROM settings WHERE user_id = ?',
        (user_id,), one=True,
    )


def set_automation_mode(user_id, mode, enabled=None):
    """Persist the automation mode. Defaults to disabled on invalid input."""
    if mode not in AUTOMATION_MODES:
        mode = 'disabled'
    if enabled is None:
        enabled = 1 if mode != 'disabled' else 0
    update_user_settings(
        user_id,
        automation_mode=mode,
        automation_enabled=1 if enabled else 0,
    )


def set_automation_enabled(user_id, enabled):
    """Pause (enabled=0) or resume (enabled=1) automation without changing mode."""
    ensure_default_settings(user_id)
    execute_db(
        'UPDATE settings SET automation_enabled = ? WHERE user_id = ?',
        (1 if enabled else 0, user_id),
    )


def create_automation_action(user_id, action_type, description,
                             network_id=None, device_id=None,
                             target_scope='device', risk_level='low',
                             proposed_config=None):
    """Record a proposed automation action in the pending queue."""
    return execute_db(
        '''INSERT INTO automation_actions
           (user_id, network_id, device_id, action_type, target_scope,
            risk_level, status, description, proposed_config, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)''',
        (user_id, network_id, device_id, action_type, target_scope,
         risk_level, description, proposed_config,
         datetime.now().isoformat()),
    )


def get_pending_automation_actions(user_id):
    return query_db(
        '''SELECT * FROM automation_actions
           WHERE user_id = ? AND status = 'pending'
           ORDER BY id''',
        (user_id,),
    )


def get_automation_history(user_id, limit=50):
    return query_db(
        '''SELECT * FROM automation_actions
           WHERE user_id = ?
           ORDER BY id DESC LIMIT ?''',
        (user_id, limit),
    )


def approve_automation_action(action_id, user_id):
    """Approve a pending action and return its row, or None."""
    row = query_db(
        'SELECT * FROM automation_actions WHERE id = ? AND user_id = ?',
        (action_id, user_id), one=True,
    )
    if not row or row['status'] != 'pending':
        return None
    execute_db(
        'UPDATE automation_actions SET status = ?, approved_by = ?, approved_at = ? WHERE id = ?',
        ('approved', user_id, datetime.now().isoformat(), action_id),
    )
    return query_db(
        'SELECT * FROM automation_actions WHERE id = ?', (action_id,), one=True,
    )


def reject_automation_action(action_id, user_id):
    row = query_db(
        'SELECT * FROM automation_actions WHERE id = ? AND user_id = ?',
        (action_id, user_id), one=True,
    )
    if not row or row['status'] != 'pending':
        return False
    execute_db(
        'UPDATE automation_actions SET status = ?, approved_by = ?, approved_at = ? WHERE id = ?',
        ('rejected', user_id, datetime.now().isoformat(), action_id),
    )
    return True


def execute_automation_action(action_id, user_id):
    """Execute an approved action using its registered executor."""
    row = query_db(
        'SELECT * FROM automation_actions WHERE id = ? AND user_id = ?',
        (action_id, user_id), one=True,
    )
    if not row or row['status'] != 'approved':
        return None
    action = dict(row)
    action_type = action.get('action_type', '')
    executor = _AUTOMATION_EXECUTORS.get(action_type)
    if not executor:
        execute_db(
            'UPDATE automation_actions SET status = ?, executed_at = ?, result = ?, error = ? WHERE id = ?',
            ('failed', datetime.now().isoformat(),
             json.dumps({'executed': False}),
             'no remediation executor', action_id),
        )
        return query_db(
            'SELECT * FROM automation_actions WHERE id = ?', (action_id,), one=True,
        )
    try:
        success, result, error = executor(action, user_id)
        if success:
            execute_db(
                'UPDATE automation_actions SET status = ?, executed_at = ?, result = ?, error = NULL WHERE id = ?',
                ('executed', datetime.now().isoformat(),
                 json.dumps(result or {'executed': True}), action_id),
            )
        else:
            execute_db(
                'UPDATE automation_actions SET status = ?, executed_at = ?, result = ?, error = ? WHERE id = ?',
                ('failed', datetime.now().isoformat(),
                 json.dumps(result or {}), error or 'executor failure', action_id),
            )
    except Exception as exc:
        execute_db(
            'UPDATE automation_actions SET status = ?, executed_at = ?, result = ?, error = ? WHERE id = ?',
            ('failed', datetime.now().isoformat(),
             json.dumps({'executed': False}), str(exc), action_id),
        )
    return query_db(
        'SELECT * FROM automation_actions WHERE id = ?', (action_id,), one=True,
    )


# --- Automation executor registry ---
# Executors map action_type -> callable(action_dict, user_id) -> (success, result_dict, error_str|None)
_AUTOMATION_EXECUTORS = {}


def _automation_is_high_risk(action):
    """Return True if the action is high-risk and must never auto-execute."""
    def _get(obj, key, default=None):
        return obj[key] if key in obj.keys() else default
    risk_level = _get(action, 'risk_level', 'low')
    action_type = _get(action, 'action_type', '')
    if risk_level == 'high':
        return True
    high_risk_types = {'config_push', 'delete_device', 'delete_network', 'delete_link',
                       'reload', 'shutdown_interface', 'configure_device'}
    if action_type in high_risk_types:
        return True
    return False


def _executor_review_finding(action, user_id):
    """Review all unreviewed security findings for the action's device/network."""
    device_id = action.get('device_id')
    network_id = action.get('network_id')
    findings = get_security_findings(user_id, device_id=device_id)
    count = 0
    for f in findings:
        if f['review_status'] == 'unreviewed':
            review_security_finding(f['id'], user_id, 'reviewed')
            count += 1
    return True, {'reviewed': count}, None


def _executor_create_snapshot(action, user_id):
    """Create a snapshot for the action's network or device."""
    device_id = action.get('device_id')
    network_id = action.get('network_id')
    device = get_device_by_id(device_id, user_id) if device_id else None
    if device and not network_id:
        network_id = device['network_id'] if 'network_id' in device.keys() else None
    if network_id:
        save_network_snapshot(
            network_id, user_id,
            f'Automated snapshot for action #{action["id"]}',
        )
        if device_id:
            config = get_device_config(device_id, user_id)
            if config:
                save_snapshot(
                    user_id, f'Automated snapshot for action #{action["id"]}',
                    config['config_text'],
                    device_name=device['name'] if device else None,
                    snapshot_type='automated',
                )
        return True, {'snapshot_created': True, 'network_id': network_id}, None
    if device_id:
        config = get_device_config(device_id, user_id)
        if not config:
            return False, {}, 'No config for device'
        save_snapshot(user_id, f'Automated snapshot for action #{action["id"]}',
                      config['config_text'],
                      device_name=device['name'] if device else None,
                      snapshot_type='automated')
        return True, {'snapshot_created': True}, None
    save_snapshot(user_id, f'Automated snapshot for action #{action["id"]}',
                  '', snapshot_type='automated')
    return True, {'snapshot_created': True}, None


def _executor_resolve_alert(action, user_id):
    """Resolve alerts for the action's device."""
    device_id = action.get('device_id')
    alerts = get_user_alerts(user_id, resolved=0)
    count = 0
    for a in alerts:
        if a.get('device_id') == device_id:
            resolve_alert(a['id'], user_id)
            count += 1
    return True, {'resolved': count}, None


def _executor_full_automation_workflow(action, user_id):
    """Build a network from a proposed configuration and simulate it.

    Internal only: this action type is never auto-executed without approval.
    The proposed configuration is taken from the action's JSON target; a
    malformed target fails honestly instead of creating anything.
    """
    try:
        target = json.loads(action.get('proposed_config') or '{}')
    except (TypeError, ValueError):
        return False, {'executed': False}, 'Invalid proposed_config JSON'
    if not isinstance(target, dict):
        return False, {'executed': False}, 'Invalid proposed_config'
    config_text = target.get('config_text') or ''
    if not str(config_text).strip():
        return False, {'executed': False}, 'No configuration supplied for full automation workflow'
    blocks = analyze_config_devices(str(config_text), vendor=target.get('vendor', 'auto'))
    if not blocks:
        return False, {'executed': False}, 'No device blocks found in configuration'
    network_id = create_network(user_id, target.get('network_name') or 'Automated Network')
    created = []
    for block in blocks:
        name = block.get('name') or f"Device {len(created) + 1}"
        device_id = create_device(
            user_id,
            name,
            device_type=block.get('device_type', 'router'),
            vendor=block.get('vendor') or 'unknown',
            network_id=network_id,
            config_text=block.get('config_text'),
            source='automation',
        )
        created.append((device_id, block))

    parsed = {
        device_id: internal_simulation.parse_device_config(
            block.get('config_text') or '', block.get('vendor') or 'cisco'
        )
        for device_id, block in created
    }
    links_created = 0
    for left in range(len(created)):
        for right in range(left + 1, len(created)):
            link_made = False
            for source_entry in parsed[created[left][0]]['interfaces'].values():
                if link_made or not source_entry.get('ip') or not source_entry.get('network'):
                    continue
                for target_entry in parsed[created[right][0]]['interfaces'].values():
                    if target_entry.get('ip') and target_entry.get('network') == source_entry['network']:
                        try:
                            add_link(
                                user_id, created[left][0], created[right][0],
                                source_entry.get('name'), target_entry.get('name'),
                                network_id,
                            )
                            links_created += 1
                        except ValueError:
                            pass
                        link_made = True
                        break

    simulation = run_network_simulation(network_id, user_id)
    summary = dict(simulation.get('summary') or {})
    summary.setdefault('device_count', len(created))
    summary.setdefault('link_count', links_created)
    return True, {
        'executed': True,
        'network_id': network_id,
        'device_ids': [device_id for device_id, _ in created],
        'links_created': links_created,
        'simulation': {
            'summary': summary,
            'run_id': simulation.get('run_id'),
        },
    }, None


_AUTOMATION_EXECUTORS['review_finding'] = _executor_review_finding
_AUTOMATION_EXECUTORS['create_snapshot'] = _executor_create_snapshot
_AUTOMATION_EXECUTORS['resolve_alert'] = _executor_resolve_alert
_AUTOMATION_EXECUTORS['full_automation_workflow'] = _executor_full_automation_workflow

# The only action types Full mode may execute without a separate approval.
# ``full_automation_workflow`` is deliberately absent: building a network
# from raw configuration always requires explicit human approval.
AUTO_EXECUTABLE_ACTION_TYPES = {'review_finding', 'create_snapshot', 'resolve_alert'}


def auto_execute_permitted_actions(user_id):
    """In full mode, auto-execute pending actions that are low-risk and have executors.

    Full mode itself is the standing approval for the low-risk internal
    action types in ``AUTO_EXECUTABLE_ACTION_TYPES`` only; every other
    pending action is left untouched. Automation that is paused or
    disabled never executes anything.

    Returns list of executed action ids. High-risk actions are left pending.
    """
    settings = get_automation_settings(user_id)
    mode = settings['automation_mode'] if settings else 'disabled'
    enabled = settings['automation_enabled'] if settings and 'automation_enabled' in settings.keys() else 0
    if mode != 'full' or not enabled:
        return []
    pending = get_pending_automation_actions(user_id)
    executed = []
    for action in pending:
        if action['action_type'] not in AUTO_EXECUTABLE_ACTION_TYPES:
            continue
        if _automation_is_high_risk(action):
            continue
        if not _AUTOMATION_EXECUTORS.get(action['action_type']):
            continue
        approve_automation_action(action['id'], user_id)
        result = execute_automation_action(action['id'], user_id)
        if result:
            executed.append(action['id'])
    return executed


def analyze_and_propose_actions(user_id):
    """Analyze security findings and propose automation actions based on mode.

    - disabled: return [] (no actions)
    - semi: create pending review_finding actions for unreviewed findings
    - full: create pending actions, then auto-execute permitted low-risk ones

    Deduplicates: if a pending action already exists for the same finding,
    no new action is created.
    """
    settings = get_automation_settings(user_id)
    mode = settings['automation_mode'] if settings else 'disabled'
    enabled = settings['automation_enabled'] if settings and 'automation_enabled' in settings.keys() else 0

    if mode == 'disabled' or not enabled:
        return []

    findings = get_security_findings(user_id, review_status='unreviewed')
    created = []

    # Track existing pending actions to avoid duplicates. Only pending
    # actions block a new proposal: rejected/executed ones do not, and a
    # malformed stored proposed_config must never crash analysis.
    pending = get_pending_automation_actions(user_id)
    pending_keys = set()
    for a in pending:
        key = (a['action_type'], a['device_id'] if 'device_id' in a.keys() else None,
               a['network_id'] if 'network_id' in a.keys() else None)
        pending_keys.add(key)

    def _propose(action_type, description, device_id=None, network_id=None):
        key = (action_type, device_id, network_id)
        if key in pending_keys:
            return None
        aid = create_automation_action(
            user_id, action_type, description,
            device_id=device_id, network_id=network_id, risk_level='low')
        created.append(aid)
        pending_keys.add(key)
        return aid

    snapshot_networks_covered = set()
    for f in findings:
        device_id = f['device_id'] if 'device_id' in f.keys() else None
        network_id = f['network_id'] if 'network_id' in f.keys() else None

        # Propose review_finding for each unreviewed finding
        _propose(
            'review_finding',
            f"Review security finding: {f['rule_id']} ({f['title']})",
            device_id=device_id, network_id=network_id,
        )

        # Propose create_snapshot for the finding's device
        if device_id:
            device = get_device_by_id(device_id, user_id)
            if device and not network_id and 'network_id' in device.keys():
                network_id = device['network_id']
            _propose(
                'create_snapshot',
                f"Create snapshot for device {device['name'] if device else device_id}",
                device_id=device_id, network_id=network_id,
            )
            if network_id:
                snapshot_networks_covered.add(network_id)

    # Snapshot proposals are per network: a snapshot for network B is never
    # suppressed by a pending snapshot for network A.
    for network in get_user_networks(user_id) or []:
        network_id = network['id']
        if network_id in snapshot_networks_covered:
            continue
        if not get_network_devices(network_id, user_id):
            continue
        _propose(
            'create_snapshot',
            f"Create snapshot for network {network['name']}",
            device_id=None, network_id=network_id,
        )

    # In Full mode with findings but no device/network snapshot targets at
    # all, still propose one general snapshot so the snapshot step runs.
    if findings and mode == 'full' and not any(
        key[0] == 'create_snapshot' for key in pending_keys
    ):
        _propose('create_snapshot', 'Create snapshot', device_id=None, network_id=None)

    if mode == 'full':
        auto_execute_permitted_actions(user_id)

    return created


# =============================================================================
# SECURITY FINDINGS
# =============================================================================

def _security_finding_columns():
    conn = get_db_connection()
    try:
        rows = conn.execute('PRAGMA table_info(security_findings)').fetchall()
        return {row[1] for row in rows}
    finally:
        conn.close()


def _classify_finding(finding):
    rule_id = finding.get('rule_id', '') if hasattr(finding, 'get') else ''
    classification = finding.get('remediation_classification') if hasattr(finding, 'get') else None
    if not classification:
        try:
            import security_auditor
            classification = security_auditor.get_remediation_classification(rule_id)
        except Exception:
            classification = 'manual'
    risk = finding.get('remediation_risk') if hasattr(finding, 'get') else None
    if not risk:
        risk = {'safe_auto': 'low', 'approval_required': 'medium', 'manual': 'high'}.get(
            classification, 'high'
        )
    return classification, risk


def save_security_findings(user_id, findings, device_id=None, network_id=None):
    """Persist security audit findings, replacing prior unreviewed ones for the device."""
    if device_id:
        execute_db(
            'DELETE FROM security_findings WHERE user_id = ? AND device_id = ? AND review_status = ?',
            (user_id, device_id, 'unreviewed'),
        )
    columns = _security_finding_columns()
    has_classification = 'remediation_classification' in columns
    has_risk = 'remediation_risk' in columns
    ids = []
    for finding in findings:
        classification, risk = _classify_finding(finding)
        auto_fix = 1 if (
            finding.get('remediation_auto_fix_available') or classification == 'safe_auto'
        ) else 0
        base_columns = (
            'user_id, device_id, network_id, rule_id, vendor, severity, '
            'title, evidence, line_number, explanation, remediation, '
            'confidence, status, review_status, remediation_auto_fix_available'
        )
        placeholders = '?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?'
        values = [
            user_id, device_id, network_id,
            finding.get('rule_id', ''),
            finding.get('vendor', ''),
            finding.get('severity', 'medium'),
            finding.get('title', ''),
            finding.get('evidence', ''),
            finding.get('line'),
            finding.get('explanation', ''),
            finding.get('remediation', ''),
            finding.get('confidence', 1.0),
            finding.get('status', 'confirmed'),
            'unreviewed',
            auto_fix,
        ]
        extra_columns = ''
        if has_classification:
            extra_columns += ', remediation_classification'
            placeholders += ', ?'
            values.append(classification)
        if has_risk:
            extra_columns += ', remediation_risk'
            placeholders += ', ?'
            values.append(risk)
        values.append(datetime.now().isoformat())
        cursor = execute_db(
            f'INSERT INTO security_findings ({base_columns}{extra_columns}, created_at) '
            f'VALUES ({placeholders}, ?)',
            tuple(values),
        )
        ids.append(cursor)
    return ids


def _finding_as_dict(row):
    if row is None:
        return None
    data = dict(row)
    classification, risk = _classify_finding(data)
    data.setdefault('remediation_classification', classification)
    if not data.get('remediation_classification'):
        data['remediation_classification'] = classification
    if not data.get('remediation_risk'):
        data['remediation_risk'] = risk
    return data


def get_security_findings(user_id, device_id=None, review_status=None):
    if device_id:
        rows = query_db(
            'SELECT * FROM security_findings WHERE user_id = ? AND device_id = ? ORDER BY id',
            (user_id, device_id),
        )
    elif review_status:
        rows = query_db(
            'SELECT * FROM security_findings WHERE user_id = ? AND review_status = ? ORDER BY id',
            (user_id, review_status),
        )
    else:
        rows = query_db(
            'SELECT * FROM security_findings WHERE user_id = ? ORDER BY id',
            (user_id,),
        )
    return [_finding_as_dict(row) for row in rows]


def get_security_finding(finding_id, user_id):
    row = query_db(
        'SELECT * FROM security_findings WHERE id = ? AND user_id = ?',
        (finding_id, user_id),
        one=True
    )
    return _finding_as_dict(row)


def review_security_finding(finding_id, user_id, review_status):
    """Set review_status to 'reviewed', 'false_positive', or 'unreviewed'."""
    if review_status not in ('reviewed', 'false_positive', 'unreviewed'):
        return False
    execute_db(
        'UPDATE security_findings SET review_status = ? WHERE id = ? AND user_id = ?',
        (review_status, finding_id, user_id),
    )
    return True


# =============================================================================
# MONITORING EVENTS
# =============================================================================

def get_monitoring_status(user_id):
    """Return whether optional monitoring tools are available."""
    import shutil
    return {
        'tshark_available': shutil.which('tshark') is not None,
        'suricata_available': shutil.which('suricata') is not None,
    }


def store_monitoring_event(user_id, source, timestamp, severity='info',
                           src_ip=None, dst_ip=None, evidence=None):
    return execute_db(
        '''INSERT INTO monitoring_events
           (user_id, source, timestamp, severity, src_ip, dst_ip, evidence, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
        (user_id, source, timestamp, severity, src_ip, dst_ip,
         json.dumps(evidence) if not isinstance(evidence, str) else evidence,
         datetime.now().isoformat()),
    )


def get_monitoring_events(user_id, limit=100):
    return query_db(
        'SELECT * FROM monitoring_events WHERE user_id = ? ORDER BY id DESC LIMIT ?',
        (user_id, limit),
    )


def acknowledge_monitoring_event(event_id, user_id):
    execute_db(
        'UPDATE monitoring_events SET acknowledged = 1 WHERE id = ? AND user_id = ?',
        (event_id, user_id),
    )

"""Local per-user authentication, permissions, telemetry and response audit storage."""
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time
import uuid

ROLES = {'owner', 'admin', 'analyst'}
PUBLIC_USER = 'id,email,name,role,status,created_at'
ITERATIONS = 600_000


class AccessDenied(ValueError):
    pass


def token_hash(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def normalize_email(value):
    value = str(value).strip().lower()
    if len(value) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value):
        raise ValueError('Enter a valid email address.')
    return value


def password_hash(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise ValueError('Use a password between 12 and 128 characters.')
    salt = secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)
    return f'{salt.hex()}:{ITERATIONS}:{digest.hex()}'


def verify_password(password, encoded):
    if not isinstance(password, str) or len(password) > 128:
        return False
    try:
        salt, rounds, expected = encoded.split(':')
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(actual.hex(), expected)
    except (ValueError, TypeError):
        return False


def validate_ip(value, protected=()):
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError('Enter one IP address, not a hostname or network range.') from exc
    if address.is_loopback or address.is_multicast or address.is_unspecified or str(address) == '255.255.255.255':
        raise ValueError('Loopback, broadcast, multicast and unspecified addresses cannot be blocked.')
    if str(address) in {str(ipaddress.ip_address(v)) for v in protected if v}:
        raise ValueError('This is a protected local interface or default gateway.')
    return str(address)


class Store:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        with self.db() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS users (
                  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
                  password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','admin','analyst')),
                  status TEXT NOT NULL CHECK(status IN ('active','pending','disabled')), created_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS login_attempts (email TEXT NOT NULL, at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS invitations (hash TEXT PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL,
                  expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0, creator TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
                  actor TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, action TEXT NOT NULL, ip TEXT NOT NULL,
                  ttl INTEGER NOT NULL, reason TEXT NOT NULL, actor_id TEXT NOT NULL, session_hash TEXT NOT NULL,
                  state TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL, error TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS blocks (id TEXT PRIMARY KEY, ip TEXT NOT NULL, state TEXT NOT NULL,
                  applied_at REAL NOT NULL, expires_at REAL NOT NULL, rules TEXT NOT NULL, reason TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
                  source_kind TEXT NOT NULL, remote_ip TEXT NOT NULL, prediction TEXT NOT NULL,
                  confidence REAL NOT NULL, anomaly REAL NOT NULL, features TEXT NOT NULL, metadata TEXT NOT NULL,
                  status TEXT NOT NULL DEFAULT 'new');
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS flow_time ON flows(at);
                CREATE INDEX IF NOT EXISTS job_state ON jobs(state);
            ''')

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.path, timeout=20)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('PRAGMA journal_mode=WAL')
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def _audit(self, c, actor, action, details):
        c.execute('INSERT INTO audit(at,actor,action,details) VALUES(?,?,?,?)',
                  (self.clock(), actor, action, json.dumps(details, ensure_ascii=True)))

    def _actor(self, c, token, roles=ROLES):
        row = c.execute(f'SELECT {",".join("u." + v for v in PUBLIC_USER.split(","))} FROM sessions s '
                        'JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>? AND u.status=?',
                        (token_hash(token), self.clock(), 'active')).fetchone()
        if row is None or row['role'] not in roles:
            raise AccessDenied('Sign in with an authorized account to perform this action.')
        return dict(row)

    def actor(self, token, roles=ROLES):
        with self.db() as c:
            return self._actor(c, token, roles)

    def has_users(self):
        with self.db() as c:
            return bool(c.execute('SELECT 1 FROM users LIMIT 1').fetchone())

    def bootstrap(self, name, email, password):
        email = normalize_email(email)
        encoded = password_hash(password)
        name = str(name).strip()
        if not 2 <= len(name) <= 100:
            raise ValueError('Name must contain 2 to 100 characters.')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise AccessDenied('The first owner has already been created.')
            user_id = uuid.uuid4().hex
            c.execute('INSERT INTO users VALUES(?,?,?,?,?,?,?)', (user_id, email, name, encoded, 'owner', 'active', self.clock()))
            self._audit(c, email, 'owner_bootstrap', {'user_id': user_id})
        return self.login(email, password)

    def signup(self, name, email, password, role='analyst', invitation=''):
        if role not in ROLES:
            raise ValueError('Unknown role.')
        email = normalize_email(email)
        encoded = password_hash(password)
        name = str(name).strip()
        if not 2 <= len(name) <= 100:
            raise ValueError('Name must contain 2 to 100 characters.')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise AccessDenied('Create the first owner before signing up.')
            if c.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
                raise ValueError('This email is already registered.')
            status = 'pending'
            if invitation:
                entry = c.execute('SELECT * FROM invitations WHERE hash=? AND used=0 AND expires>?',
                                  (token_hash(invitation.strip()), self.clock())).fetchone()
                if entry is None or entry['email'] != email or entry['role'] != role:
                    raise AccessDenied('Invitation is invalid, expired, used, or intended for another email/role.')
                creator = c.execute('SELECT role,status FROM users WHERE id=?', (entry['creator'],)).fetchone()
                if creator is None or creator['role'] != 'owner' or creator['status'] != 'active':
                    raise AccessDenied('The invitation creator is no longer an active owner.')
                c.execute('UPDATE invitations SET used=1 WHERE hash=?', (entry['hash'],))
                status = 'active'
            elif role != 'analyst':
                raise AccessDenied('Owner and admin sign-up requires an owner-issued invitation.')
            c.execute('INSERT INTO users VALUES(?,?,?,?,?,?,?)', (uuid.uuid4().hex, email, name, encoded, role, status, self.clock()))
            self._audit(c, email, 'signup', {'role': role, 'status': status})
        return status

    def login(self, email, password):
        email = normalize_email(email)
        token = secrets.token_urlsafe(32)
        failure = False
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('DELETE FROM login_attempts WHERE at<?', (self.clock() - 900,))
            count = c.execute('SELECT COUNT(*) FROM login_attempts WHERE email=?', (email,)).fetchone()[0]
            if count >= 5:
                raise AccessDenied('Too many attempts. Wait 15 minutes before trying again.')
            row = c.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
            valid = verify_password(password, row['password']) if row else verify_password(password, '00' * 24 + f':{ITERATIONS}:' + '00' * 32)
            if row is None or not valid or row['status'] != 'active':
                c.execute('INSERT INTO login_attempts VALUES(?,?)', (email, self.clock()))
                self._audit(c, email, 'login_failed', {})
                failure = True
            else:
                c.execute('DELETE FROM login_attempts WHERE email=?', (email,))
                c.execute('INSERT INTO sessions VALUES(?,?,?)', (token_hash(token), row['id'], self.clock() + 8 * 3600))
                self._audit(c, email, 'login', {})
        if failure:
            raise AccessDenied('Incorrect credentials, or the account is pending/disabled.')
        return token

    def logout(self, token):
        with self.db() as c:
            actor = self._actor(c, token)
            c.execute('DELETE FROM sessions WHERE hash=?', (token_hash(token),))
            self._audit(c, actor['email'], 'logout', {})

    def invite(self, token, email, role):
        if role not in ROLES:
            raise ValueError('Unknown role.')
        email = normalize_email(email)
        invitation = secrets.token_urlsafe(32)
        with self.db() as c:
            actor = self._actor(c, token, {'owner'})
            c.execute('INSERT INTO invitations VALUES(?,?,?,?,?,?)',
                      (token_hash(invitation), email, role, self.clock() + 48 * 3600, 0, actor['id']))
            self._audit(c, actor['email'], 'invite_created', {'email': email, 'role': role, 'valid_hours': 48})
        return invitation

    def users(self, token):
        with self.db() as c:
            self._actor(c, token, {'owner'})
            return [dict(v) for v in c.execute(f'SELECT {PUBLIC_USER} FROM users ORDER BY created_at')]

    def update_user(self, token, user_id, role, status):
        if role not in ROLES or status not in {'active', 'pending', 'disabled'}:
            raise ValueError('Invalid role or account status.')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            actor = self._actor(c, token, {'owner'})
            old = c.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
            if old is None:
                raise ValueError('User not found.')
            if old['role'] == 'owner' and old['status'] == 'active' and (role != 'owner' or status != 'active'):
                owners = c.execute("SELECT COUNT(*) FROM users WHERE role='owner' AND status='active'").fetchone()[0]
                if owners <= 1:
                    raise AccessDenied('The last active owner cannot be disabled or demoted.')
            c.execute('UPDATE users SET role=?,status=? WHERE id=?', (role, status, user_id))
            c.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            self._audit(c, actor['email'], 'user_updated', {'email': old['email'], 'role': role, 'status': status})

    def change_password(self, token, old_password, new_password):
        encoded = password_hash(new_password)
        with self.db() as c:
            actor = self._actor(c, token)
            old = c.execute('SELECT password FROM users WHERE id=?', (actor['id'],)).fetchone()[0]
            if not verify_password(old_password, old):
                raise AccessDenied('Current password is incorrect.')
            c.execute('UPDATE users SET password=? WHERE id=?', (encoded, actor['id']))
            c.execute('DELETE FROM sessions WHERE user_id=?', (actor['id'],))
            self._audit(c, actor['email'], 'password_changed', {})

    def query(self, token, table, limit=200):
        if table not in {'flows', 'jobs', 'blocks', 'audit'}:
            raise ValueError('Unsupported table.')
        with self.db() as c:
            self._actor(c, token, {'owner'} if table == 'audit' else ROLES)
            order = 'at' if table in {'flows', 'audit'} else ('created_at' if table == 'jobs' else 'applied_at')
            columns = 'id,action,ip,ttl,reason,actor_id,state,created_at,updated_at,error' if table == 'jobs' else '*'
            return [dict(v) for v in c.execute(f'SELECT {columns} FROM {table} ORDER BY {order} DESC LIMIT ?', (min(max(int(limit), 1), 1000),))]

    def heartbeat(self, values=None):
        with self.db() as c:
            if values is not None:
                c.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', ('agent', json.dumps(dict(values, at=self.clock()))))
            row = c.execute('SELECT value FROM settings WHERE key=?', ('agent',)).fetchone()
            return json.loads(row[0]) if row else {}

    def request_job(self, token, action, ip='', ttl=900, reason=''):
        if action not in {'block', 'unblock', 'capture_start', 'capture_stop'}:
            raise ValueError('Unknown response action.')
        if not 30 <= int(ttl) <= 86400:
            raise ValueError('Block duration must be between 30 seconds and 24 hours.')
        if len(str(reason).strip()) < 8 or len(str(reason)) > 500:
            raise ValueError('Provide a reason between 8 and 500 characters.')
        agent = self.heartbeat()
        if action in {'block', 'unblock'}:
            ip = validate_ip(ip, agent.get('protected_ips', []) if action == 'block' else [])
        if action == 'capture_start':
            ip = str(ipaddress.IPv4Address(ip))
            if ip not in [entry['ip'] for entry in agent.get('interfaces', [])]:
                raise ValueError('Select an interface advertised by the Windows agent.')
        job_id = uuid.uuid4().hex
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            actor = self._actor(c, token, {'owner', 'admin'})
            if action == 'block' and (c.execute("SELECT 1 FROM blocks WHERE ip=? AND state='active'", (ip,)).fetchone() or
                                     c.execute("SELECT 1 FROM jobs WHERE ip=? AND action='block' AND state IN ('queued','running')", (ip,)).fetchone()):
                raise ValueError('This IP is already blocked or has a pending block request.')
            if action == 'unblock' and not c.execute("SELECT 1 FROM blocks WHERE ip=? AND state IN ('active','expiry_failed')", (ip,)).fetchone():
                raise ValueError('No active Sentinel block exists for this address.')
            c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                      (job_id, action, ip, int(ttl), str(reason).strip(), actor['id'], token_hash(token), 'queued', self.clock(), self.clock(), ''))
            self._audit(c, actor['email'], 'response_requested', {'job': job_id, 'action': action, 'ip': ip, 'reason': reason})
        return job_id

    def pending_jobs(self):
        with self.db() as c:
            return [dict(v) for v in c.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY created_at LIMIT 20")]

    def authorize_job(self, job):
        with self.db() as c:
            row = c.execute("SELECT u.role,u.status FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.id=? AND s.hash=? AND s.expires>?",
                            (job['actor_id'], job['session_hash'], self.clock())).fetchone()
            if row is None or row['status'] != 'active' or row['role'] not in {'owner', 'admin'} or self.clock() - job['created_at'] > 600:
                raise AccessDenied('Request expired or requester no longer has an active privileged session.')

    def set_job(self, job_id, state, error=''):
        with self.db() as c:
            c.execute('UPDATE jobs SET state=?,updated_at=?,error=? WHERE id=?', (state, self.clock(), str(error)[:1000], job_id))
            self._audit(c, 'windows-agent', 'response_' + state, {'job': job_id, 'error': str(error)[:1000]})

    def claim_job(self, job_id):
        with self.db() as c:
            result = c.execute("UPDATE jobs SET state='running',updated_at=? WHERE id=? AND state='queued'", (self.clock(), job_id))
            return result.rowcount == 1

    def add_block(self, job, rules):
        with self.db() as c:
            c.execute('INSERT INTO blocks VALUES(?,?,?,?,?,?,?)',
                      (job['id'], job['ip'], 'active', self.clock(), self.clock() + job['ttl'], json.dumps(rules), job['reason']))

    def active_blocks(self, ip=None):
        with self.db() as c:
            if ip:
                return [dict(v) for v in c.execute("SELECT * FROM blocks WHERE ip=? AND state IN ('active','expiry_failed')", (ip,))]
            return [dict(v) for v in c.execute("SELECT * FROM blocks WHERE state IN ('active','expiry_failed')")]

    def set_block_state(self, block_id, state):
        with self.db() as c:
            c.execute('UPDATE blocks SET state=? WHERE id=?', (state, block_id))
            self._audit(c, 'windows-agent', 'block_' + state, {'block_id': block_id})

    def ingest(self, records, source_kind='live'):
        if source_kind not in {'live', 'uploaded'}:
            raise ValueError('Invalid telemetry source.')
        with self.db() as c:
            for record in records[:500]:
                c.execute('INSERT INTO flows(at,source_kind,remote_ip,prediction,confidence,anomaly,features,metadata) VALUES(?,?,?,?,?,?,?,?)',
                          (self.clock(), source_kind, record.get('remote_ip', ''), str(record['prediction']),
                           float(record['known_model_confidence']), float(record['anomaly_score']),
                           json.dumps(record.get('features', {})), json.dumps(record.get('metadata', {}))))
            # Bound telemetry disk growth. Audit and response history are retained.
            c.execute('DELETE FROM flows WHERE id NOT IN (SELECT id FROM flows ORDER BY id DESC LIMIT 10000)')

    def save_upload(self, token, records):
        with self.db() as c:
            actor = self._actor(c, token)
            self._audit(c, actor['email'], 'upload_analyzed', {'rows': min(len(records), 500)})
        self.ingest(records, 'uploaded')

    def set_incident_status(self, token, incident_id, status):
        if status not in {'new', 'investigating', 'resolved'}:
            raise ValueError('Invalid incident status.')
        with self.db() as c:
            actor = self._actor(c, token, {'owner', 'admin'})
            c.execute('UPDATE flows SET status=? WHERE id=?', (status, int(incident_id)))
            self._audit(c, actor['email'], 'incident_status', {'id': incident_id, 'status': status})

    def record_report(self, token, report_id, report_kind):
        with self.db() as c:
            actor = self._actor(c, token)
            self._audit(c, actor['email'], 'pdf_generated', {'report_id': report_id, 'kind': report_kind})

    def get_setting(self, key, default=None):
        with self.db() as c:
            row = c.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
            return json.loads(row[0]) if row else default

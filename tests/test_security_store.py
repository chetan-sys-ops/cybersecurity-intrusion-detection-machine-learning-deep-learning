import json
import pytest
from security_store import Store, AccessDenied, validate_ip, verify_password
from firewall_control import ResponseWorker, WindowsFirewall

PASSWORD = 'Test-only password 2026!'


@pytest.fixture
def workspace(tmp_path):
    now = [1_000_000.]
    store = Store(tmp_path / 'accounts.sqlite3', clock=lambda: now[0])
    token = store.bootstrap('Test Owner', 'owner@example.test', PASSWORD)
    return store, token, now


def invited_user(store, owner, email='admin@example.test', role='admin'):
    invitation = store.invite(owner, email, role)
    assert store.signup('Test User', email, PASSWORD, role, invitation) == 'active'
    return store.login(email, PASSWORD)


def test_individual_hashed_passwords_and_sessions(workspace):
    store, owner, _ = workspace
    assert store.actor(owner)['role'] == 'owner'
    with store.db() as c:
        encoded = c.execute('SELECT password FROM users').fetchone()[0]
        session = c.execute('SELECT hash FROM sessions').fetchone()[0]
    assert PASSWORD not in encoded and session != owner
    assert verify_password(PASSWORD, encoded)
    with pytest.raises(AccessDenied):
        store.actor('forged-client-session')
    store.logout(owner)
    with pytest.raises(AccessDenied):
        store.actor(owner)


def test_signup_cannot_self_grant_privileges(workspace):
    store, owner, _ = workspace
    for role in ['admin', 'owner']:
        with pytest.raises(AccessDenied):
            store.signup('Untrusted User', 'untrusted-' + role + '@example.test', PASSWORD, role)
    assert store.signup('Analyst User', 'analyst@example.test', PASSWORD) == 'pending'
    with pytest.raises(AccessDenied):
        store.login('analyst@example.test', PASSWORD)
    user = next(v for v in store.users(owner) if v['email'] == 'analyst@example.test')
    store.update_user(owner, user['id'], 'analyst', 'active')
    analyst = store.login('analyst@example.test', PASSWORD)
    with pytest.raises(AccessDenied):
        store.request_job(analyst, 'block', '203.0.113.20', reason='Attempted analyst privilege escalation')
    with pytest.raises(AccessDenied):
        store.users(analyst)
    with pytest.raises(AccessDenied):
        store.invite(analyst, 'other@example.test', 'owner')


def test_invitation_binds_role_email_expiry_and_creator(workspace):
    store, owner, now = workspace
    invitation = store.invite(owner, 'admin@example.test', 'admin')
    with pytest.raises(AccessDenied):
        store.signup('Wrong Account', 'other@example.test', PASSWORD, 'admin', invitation)
    with pytest.raises(AccessDenied):
        store.signup('Wrong Role', 'admin@example.test', PASSWORD, 'owner', invitation)
    store.signup('Right Account', 'admin@example.test', PASSWORD, 'admin', invitation)
    with store.db() as c:
        assert c.execute('SELECT used FROM invitations').fetchone()[0] == 1
    expired = store.invite(owner, 'expired@example.test', 'analyst')
    now[0] += 49 * 3600
    with pytest.raises(AccessDenied):
        store.signup('Expired Invite', 'expired@example.test', PASSWORD, 'analyst', expired)


def test_last_owner_and_role_revocation(workspace):
    store, owner, _ = workspace
    user = store.actor(owner)
    with pytest.raises(AccessDenied):
        store.update_user(owner, user['id'], 'analyst', 'disabled')
    admin = invited_user(store, owner)
    admin_id = store.actor(admin)['id']
    store.update_user(owner, admin_id, 'analyst', 'active')
    with pytest.raises(AccessDenied):
        store.actor(admin)


def test_password_change_and_expiry_revoke_sessions(workspace):
    store, owner, now = workspace
    second = store.login('owner@example.test', PASSWORD)
    store.change_password(owner, PASSWORD, PASSWORD + ' changed')
    for token in [owner, second]:
        with pytest.raises(AccessDenied):
            store.actor(token)
    new = store.login('owner@example.test', PASSWORD + ' changed')
    now[0] += 8 * 3600 + 1
    with pytest.raises(AccessDenied):
        store.actor(new)


def test_login_rate_limit(workspace):
    store, owner, now = workspace
    for _ in range(5):
        with pytest.raises(AccessDenied):
            store.login('owner@example.test', 'wrong-password')
    with pytest.raises(AccessDenied, match='Too many'):
        store.login('owner@example.test', PASSWORD)
    now[0] += 901
    assert store.actor(store.login('owner@example.test', PASSWORD))['role'] == 'owner'


@pytest.mark.parametrize('address', ['127.0.0.1', '::1', '0.0.0.0', '255.255.255.255', '224.0.0.1',
                                   '10.0.0.0/8', 'example.com', '1.2.3.4;Remove-NetFirewallRule'])
def test_block_rejects_broad_or_unsafe_addresses(address):
    with pytest.raises(ValueError):
        validate_ip(address)


class FakeFirewall:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def block(self, block_id, ip):
        if self.fail:
            raise RuntimeError('Test firewall operation failed')
        self.calls.append(('block', ip))
        return ['inbound', 'outbound']

    def unblock(self, block_id, ip):
        self.calls.append(('unblock', ip))


def test_response_is_queued_applied_then_expired(workspace):
    store, owner, now = workspace
    firewall = FakeFirewall()
    job = store.request_job(owner, 'block', '203.0.113.20', ttl=60, reason='Verified test response fixture')
    assert store.query(owner, 'jobs')[0]['state'] == 'queued'
    assert not store.active_blocks()
    ResponseWorker(store, firewall).tick()
    assert store.query(owner, 'jobs')[0]['state'] == 'applied'
    assert store.active_blocks()[0]['ip'] == '203.0.113.20'
    now[0] += 61
    ResponseWorker(store, firewall).tick()
    assert not store.active_blocks()
    assert firewall.calls == [('block', '203.0.113.20'), ('unblock', '203.0.113.20')]


def test_firewall_failure_never_claims_applied(workspace):
    store, owner, _ = workspace
    store.request_job(owner, 'block', '203.0.113.20', reason='Testing failed firewall operation')
    ResponseWorker(store, FakeFirewall(fail=True)).tick()
    assert store.query(owner, 'jobs')[0]['state'] == 'failed'
    assert not store.active_blocks()


def test_worker_rechecks_requester_privilege(workspace):
    store, owner, _ = workspace
    admin = invited_user(store, owner)
    admin_id = store.actor(admin)['id']
    store.request_job(admin, 'block', '203.0.113.20', reason='Testing pending role revocation')
    store.update_user(owner, admin_id, 'analyst', 'active')
    firewall = FakeFirewall()
    ResponseWorker(store, firewall).tick()
    assert not firewall.calls
    assert store.query(owner, 'jobs')[0]['state'] == 'failed'


def test_gateway_and_local_addresses_are_protected(workspace):
    store, owner, _ = workspace
    store.heartbeat({'protected_ips': ['192.168.1.1', '192.168.1.2']})
    with pytest.raises(ValueError):
        store.request_job(owner, 'block', '192.168.1.1', reason='Cannot block protected gateway')


def test_firewall_adapter_requires_os_confirmation(tmp_path):
    from types import SimpleNamespace
    commands = []
    def runner(arguments, **kwargs):
        commands.append(arguments)
        return SimpleNamespace(returncode=0, stdout=json.dumps({'state': 'active', 'ip': '203.0.113.20', 'rules': ['in', 'out']}), stderr='')
    firewall = WindowsFirewall(tmp_path, runner=runner)
    assert len(firewall.block('a' * 32, '203.0.113.20')) == 2
    assert commands[0][-1] == '203.0.113.20'
    with pytest.raises(ValueError):
        firewall.block('a;bad', '203.0.113.20')

from pathlib import Path
import pytest
from security_store import Store

PASSWORD = 'Isolated UI test password 2026!'


def authenticated_app(monkeypatch, tmp_path, role='owner'):
    monkeypatch.setenv('SENTINEL_STATE_DIR', str(tmp_path / 'state'))
    store = Store(tmp_path / 'state' / 'sentinel.sqlite3')
    owner = store.bootstrap('UI Test Owner', 'owner@example.test', PASSWORD)
    token = owner
    if role != 'owner':
        email = role + '@example.test'
        invitation = store.invite(owner, email, role)
        store.signup('UI Test ' + role, email, PASSWORD, role, invitation)
        token = store.login(email, PASSWORD)
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file(Path('dashboard.py').resolve())
    app.session_state['auth_token'] = token
    return app.run(timeout=60), store, token


def test_first_owner_setup_form(monkeypatch, tmp_path):
    monkeypatch.setenv('SENTINEL_STATE_DIR', str(tmp_path / 'state'))
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file(Path('dashboard.py').resolve()).run(timeout=60)
    assert not app.exception
    app.text_input(key='bootstrap_name').input('UI Test Owner')
    app.text_input(key='bootstrap_email').input('owner@example.test')
    app.text_input(key='bootstrap_password').input(PASSWORD)
    app.text_input(key='bootstrap_confirm').input(PASSWORD)
    app.button[0].click().run(timeout=60)
    assert not app.exception and not app.error
    assert app.button(key='logout').label == 'Sign out'


@pytest.mark.parametrize('role', ['owner', 'admin', 'analyst'])
def test_authenticated_pages_and_permission_specific_controls(monkeypatch, tmp_path, role):
    app, store, token = authenticated_app(monkeypatch, tmp_path, role)
    assert not app.exception and not app.error
    app.switch_page('app_pages/live.py').run(timeout=60)
    assert not app.exception and not app.error
    block_buttons = [v for v in app.button if v.label == 'Request Windows Firewall block']
    assert bool(block_buttons) == (role in {'owner', 'admin'})
    app.switch_page('app_pages/account.py').run(timeout=60)
    assert not app.exception
    app.session_state['auth_token'] = 'forged-token'
    app.session_state['role'] = 'owner'
    app.run(timeout=60)
    assert not app.metric  # No protected overview metrics are rendered with a forged identity.


@pytest.mark.parametrize('experiment,model,novelty,target', [
    ('cicids2017_real', 'cnn', 'iforest', 'Classifier probability'),
    ('cse_cic_ids2018_real', 'gru', 'ocsvm', 'Novelty anomaly score'),
])
def test_real_research_and_explanations(monkeypatch, tmp_path, experiment, model, novelty, target):
    if not (Path('outputs') / experiment / 'results.json').exists():
        pytest.skip('Real experiment artifacts are required for this check.')
    app, store, token = authenticated_app(monkeypatch, tmp_path)
    app.switch_page('app_pages/research.py').run(timeout=60)
    app.selectbox(key='experiment').select(experiment).run(timeout=60)
    app.selectbox(key='model').select(model).run(timeout=60)
    app.selectbox(key='novelty').select(novelty).run(timeout=60)
    app.segmented_control(key='explanation_target').set_value(target).run(timeout=60)
    app.button(key='explain').click().run(timeout=60)
    assert not app.exception and not app.error


def test_analyst_can_generate_pdf(monkeypatch, tmp_path):
    if not Path('outputs/cicids2017_real/results.json').exists():
        pytest.skip('Real experiment artifacts are required for this check.')
    app, store, token = authenticated_app(monkeypatch, tmp_path, 'analyst')
    app.switch_page('app_pages/reports.py').run(timeout=60)
    app.button(key='workspace_pdf').click().run(timeout=60)
    assert not app.exception and not app.error
    assert app.session_state['pdf_workspace_pdf'][0].startswith(b'%PDF')

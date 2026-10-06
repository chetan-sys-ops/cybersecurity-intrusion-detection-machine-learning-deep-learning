"""Authenticated shared helpers. Paths and roles are revalidated server-side."""
import json
import os
from pathlib import Path
import time
import uuid
from datetime import datetime
from zoneinfo import ZoneInfo
import joblib
import pandas as pd
import streamlit as st
from security_store import AccessDenied, Store
from pdf_reports import build_report

ROOT = Path(__file__).resolve().parent


def get_store():
    directory = Path(os.environ.get('SENTINEL_STATE_DIR', str(ROOT / 'runtime'))).resolve()
    return Store(directory / 'sentinel.sqlite3')


def context(roles={'owner', 'admin', 'analyst'}):
    store = get_store()
    token = st.session_state.get('auth_token', '')
    try:
        actor = store.actor(token, roles)
    except AccessDenied:
        st.error('Your session expired or this page requires a different role. Sign in again.')
        st.stop()
    return store, token, actor


def experiment_folders():
    paths = [v.parent for v in (ROOT / 'outputs').glob('*/results.json')]
    return sorted(paths, key=lambda v: ('demo' in v.name.lower(), v.name))


def experiment_select():
    paths = experiment_folders()
    if not paths:
        st.info('Run a real experiment before using research analysis.')
        st.stop()
    selected = st.selectbox('Experiment', [v.name for v in paths], key='experiment')
    if selected not in {v.name for v in paths}:
        st.error('Invalid experiment.')
        st.stop()
    folder = ROOT / 'outputs' / selected
    results = json.loads((folder / 'results.json').read_text(encoding='utf-8'))
    if results['synthetic_demo']:
        st.warning('Synthetic demo. These results are not dissertation evidence.')
    elif results.get('data_provenance'):
        provenance = results['data_provenance']
        st.caption(f"{provenance['dataset']} | {provenance['subset_rows']:,} real sampled records | 12 features | held-out: {', '.join(results['holdout'])}")
    return folder, results


@st.cache_resource(max_entries=30)
def load_bundle(path, version):
    return joblib.load(path)


@st.cache_data(max_entries=8)
def load_test(path, version):
    return joblib.load(path)['test_features']


def model_select(folder, results):
    models = list(results['metrics'])
    if not models:
        st.info('The first model is still training.')
        st.stop()
    left, right = st.columns(2)
    model = left.selectbox('Model', models, key='model')
    novelty = right.selectbox('Novelty detector', results.get('novelty_detectors', [results['novelty_model']]), key='novelty')
    if model not in models or novelty not in results.get('novelty_detectors', [results['novelty_model']]):
        st.error('Invalid model selection.')
        st.stop()
    path = folder / f'{model}_{novelty}.joblib'
    if not path.exists():
        path = folder / f'{model}.joblib'
    return model, novelty, load_bundle(str(path), path.stat().st_mtime_ns)


def benchmark_payload(results, actor, model=None, novelty=None):
    metrics = []
    for key, entry in results['metrics'].items():
        if model and key != model:
            continue
        choices = entry.get('novelty_comparison', {results['novelty_model']: entry})
        for detector, values in choices.items():
            if novelty and detector != novelty:
                continue
            metrics.append(dict(values, model=key, novelty=detector))
    provenance = results.get('data_provenance', {})
    return {'title': 'Benchmark research report', 'analyst': actor['name'], 'role': actor['role'],
            'scope': f"{results.get('dataset') or 'Synthetic demo'}; {provenance.get('subset_rows', sum(results['split_rows'].values())):,} records; seed {results['seed']}; held-out attack {', '.join(results['holdout'])}.",
            'metrics': metrics, 'limitations': [
                'Class-capped samples and one random seed; not full-corpus or deployment-generalization evidence.',
                'Held-out Bot detection is weak in the checked configuration. Neural models may produce substantial benign false positives.',
                'CNN, LSTM and GRU process tabular feature order, not chronological flow windows.',
                'SHAP contributions explain associations, not causality or calibrated hybrid confidence.'],
            'references': ['https://www.unb.ca/cic/datasets/ids-2017.html', 'https://www.unb.ca/cic/datasets/ids-2018.html',
                           'Dataset hashes and preparation decisions: data/*_provenance.json.']}


def save_pdf(store, token, payload):
    actor = store.actor(token)
    report_id = uuid.uuid4().hex[:16]
    payload = dict(payload, report_id=report_id, analyst=actor['name'], role=actor['role'])
    content = build_report(payload)
    store.actor(token)  # Re-check after generation before writing or presenting the artifact.
    directory = ROOT / 'outputs' / 'reports'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'sentinel_{report_id}.pdf'
    path.write_bytes(content)
    store.record_report(token, report_id, payload.get('title', 'Security report'))
    return content, path.name


def report_button(store, token, payload, key='report'):
    if st.button('Generate PDF report', icon=':material/picture_as_pdf:', key=key):
        try:
            content, name = save_pdf(store, token, payload)
            st.session_state['pdf_' + key] = (content, name)
            st.success('PDF generated and added to the audit trail.')
        except Exception as exc:
            st.error(str(exc))
    if 'pdf_' + key in st.session_state:
        content, name = st.session_state['pdf_' + key]
        st.download_button('Download PDF', content, name, 'application/pdf', key='download_' + key, icon=':material/download:')


def agent_status(store):
    status = store.heartbeat()
    online = status.get('status') == 'ready' and time.time() - status.get('at', 0) < 10
    return status, online


def display_rows(rows):
    if not rows:
        st.info('No records yet.')
    else:
        frame = pd.DataFrame(rows)
        for column in ['at', 'created_at', 'updated_at', 'applied_at', 'expires_at']:
            if column in frame:
                frame[column] = frame[column].map(lambda v: datetime.fromtimestamp(float(v), ZoneInfo('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S IST'))
        st.dataframe(frame, width='stretch', hide_index=True, alt='Sentinel observation or response records')

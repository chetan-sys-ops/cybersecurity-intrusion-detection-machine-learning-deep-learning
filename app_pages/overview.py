import json
import pandas as pd
import streamlit as st
from ui_common import context, agent_status, experiment_folders, display_rows

store, token, actor = context()
st.title('Security overview')
st.caption('A single workspace for real benchmark research, live telemetry and accountable response.')
flows = store.query(token, 'flows', 500)
blocks = store.query(token, 'blocks', 200)
status, online = agent_status(store)
with st.container(horizontal=True):
    st.metric('Recent classified flows', len(flows), border=True)
    st.metric('Flagged recent flows', sum(v['prediction'] != 'Benign' for v in flows), border=True)
    st.metric('Managed active blocks', sum(v['state'] in ['active', 'expiry_failed'] for v in blocks), border=True)
    st.metric('Windows agent', 'Online' if online else 'Offline', border=True)
left, right = st.columns([1.1, 1])
with left:
    with st.container(border=True):
        st.subheader('Real-data research')
        for folder in experiment_folders():
            report = json.loads((folder / 'results.json').read_text(encoding='utf-8'))
            if report['synthetic_demo']:
                continue
            provenance = report.get('data_provenance', {})
            st.write(f"**{provenance.get('dataset', folder.name)}** - {provenance.get('subset_rows', 0):,} sampled records")
            st.caption(f"Models: {', '.join(k.upper() for k in report['metrics'])}. Isolation Forest and One-Class SVM. SHAP checked on real records.")
        st.info('The current held-out Bot results are weak. Inspect false positives and unseen recall alongside aggregate F1.')
with right:
    with st.container(border=True):
        st.subheader('Your permissions')
        permissions = {'owner': 'Manage accounts, invitations, reports, monitoring and Windows response.',
                       'admin': 'Analyze traffic, manage incidents, request IP blocking and generate reports.',
                       'analyst': 'Inspect research and telemetry, analyze uploads and generate reports.'}
        st.write(permissions[actor['role']])
        st.caption('Analyst accounts cannot request or remove firewall rules. Privileged actions are recorded in the audit trail.')
        if not online:
            st.write('To connect Windows enforcement, launch **run_live_admin.bat** and approve the Windows UAC prompt.')
        elif status.get('capture_running'):
            st.success(f"Capturing IPv4 traffic on {status.get('capture_ip')}.")
        else:
            st.write('The Windows agent is ready. An owner or admin can start capture in Live monitor and response.')
st.subheader('Recent detections')
display_rows([{k: v[k] for k in ['id', 'source_kind', 'remote_ip', 'prediction', 'confidence', 'status']} for v in flows[:15]])

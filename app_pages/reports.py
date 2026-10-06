import streamlit as st
from ui_common import context, experiment_select, benchmark_payload, report_button

store, token, actor = context()
st.title('PDF reports')
st.caption('Sentinel-branded reports with measured evidence, source context and enforcement state.')
kind = st.segmented_control('Report scope', ['Benchmark research', 'Security incidents'], default='Benchmark research', key='report_scope')
if kind == 'Benchmark research':
    folder, results = experiment_select()
    payload = benchmark_payload(results, actor)
else:
    flows = store.query(token, 'flows', 500)
    blocks = store.query(token, 'blocks', 100)
    payload = {'title': 'Security incident and response report',
               'scope': 'Recent local telemetry and uploaded flow observations. The source kind and firewall state distinguish observation from enforcement.',
               'predictions': flows, 'blocks': blocks,
               'limitations': ['Only applied, verified firewall rules represent enforcement. Queued or failed jobs do not block traffic.',
                 'Live IPv4 flow features are an experimental adapter and may differ from the training benchmark.',
                 'Uploaded observations are historical; they do not prove an ongoing attack.',
                 'Block expiration requires the administrator agent to keep running. Emergency cleanup removes only project-managed rules.'],
               'references': ['Windows Firewall: https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule',
                              'Local audit and response records: runtime/sentinel.sqlite3.']}
    st.write(f'Report includes up to {len(flows)} recent observations and {len(blocks)} response records.')
report_button(store, token, payload, key='workspace_pdf')

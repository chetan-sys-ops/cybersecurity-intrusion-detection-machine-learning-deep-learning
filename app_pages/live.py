import json
import pandas as pd
import streamlit as st
from ui_common import context, agent_status, display_rows

store, token, actor = context()
st.title('Live monitor and response')
st.caption('Windows host telemetry and per-IP inbound/outbound blocking. Applied rules affect subsequent traffic on this computer.')
status, online = agent_status(store)
if online:
    st.success('Windows administrator agent is connected.')
else:
    st.warning('Agent offline. Firewall requests remain queued until the administrator agent is connected; they are never shown as applied prematurely.')
    st.write('Double-click **run_live_admin.bat** in the project folder and approve the Windows UAC prompt.')
if status.get('capture_error'):
    st.error('Capture error: ' + status['capture_error'])

if actor['role'] in {'owner', 'admin'}:
    with st.container(border=True):
        st.subheader('Packet capture')
        interfaces = status.get('interfaces', [])
        if interfaces and online:
            options = {f"{v['name']} - {v['ip']}": v['ip'] for v in interfaces}
            interface = st.selectbox('Windows IPv4 interface', list(options), key='capture_interface')
            left, right = st.columns(2)
            if left.button('Start packet capture', icon=':material/play_arrow:'):
                try:
                    store.request_job(token, 'capture_start', options.get(interface, ''), reason='Start operator-approved IPv4 packet capture')
                    st.success('Capture start requested. Wait for agent confirmation below.')
                except Exception as exc:
                    st.error(str(exc))
            if right.button('Stop packet capture', icon=':material/stop:'):
                try:
                    store.request_job(token, 'capture_stop', reason='Stop operator-approved IPv4 packet capture')
                    st.success('Capture stop requested.')
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.info('Connect the Windows agent to discover capture interfaces.')
        st.caption('The native sensor captures IPv4 TCP/UDP headers and builds five-second flow windows. Live features are an experimental adapter, not an exact CICFlowMeter reproduction. Review flagged records before enforcing blocks.')
    with st.container(border=True):
        st.subheader('Block a remote address')
        with st.form('block_ip', clear_on_submit=True):
            ip = st.text_input('Remote IP address', placeholder='One IPv4 or IPv6 address', key='block_ip')
            minutes = st.number_input('Duration in minutes', min_value=1, max_value=1440, value=15, key='block_minutes')
            reason = st.text_area('Response reason', placeholder='Describe the observed threat or incident.', key='block_reason')
            accepted = st.checkbox('I reviewed this address and want to block its traffic on this Windows computer.', key='block_ack')
            submitted = st.form_submit_button('Request Windows Firewall block', type='primary')
        if submitted:
            try:
                if not accepted:
                    raise ValueError('Review and acknowledge the selected IP before requesting a block.')
                job = store.request_job(token, 'block', ip, int(minutes) * 60, reason)
                st.success('Block request queued: ' + job[:12] + '. Check its enforcement state below.')
            except Exception as exc:
                st.error(str(exc))
        st.caption('Local interfaces, loopback and default gateways are protected. Rules expire while the agent runs. If it is stopped, use remove_sentinel_blocks.bat for emergency cleanup.')
    with st.expander('Remove an active block'):
        blocks = [v for v in store.query(token, 'blocks') if v['state'] in ['active', 'expiry_failed']]
        if blocks:
            ip = st.selectbox('Blocked remote IP', sorted({v['ip'] for v in blocks}), key='unblock_ip')
            if st.button('Request unblock', icon=':material/lock_open:'):
                try:
                    store.request_job(token, 'unblock', ip, reason='Operator requested removal of active Sentinel rules')
                    st.success('Unblock request queued.')
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.caption('No active managed blocks.')
else:
    st.info('Analysts can inspect telemetry and response history. Only an owner or admin can start capture or request firewall changes.')


@st.fragment(run_every=3)
def telemetry():
    current_store, current_token, current_actor = context()
    agent, connected = agent_status(current_store)
    with st.container(horizontal=True):
        st.metric('Capture', 'Running' if connected and agent.get('capture_running') else 'Stopped', border=True)
        st.metric('Packets received by sensor', agent.get('packet_count', 0), border=True)
    st.subheader('Recent live classifications')
    rows = [v for v in current_store.query(current_token, 'flows', 300) if v['source_kind'] == 'live']
    display_rows([{k: v[k] for k in ['id', 'remote_ip', 'prediction', 'confidence', 'anomaly', 'status']} for v in rows[:100]])
    st.subheader('Enforcement requests')
    display_rows([{k: v[k] for k in ['id', 'action', 'ip', 'state', 'reason', 'error']} for v in current_store.query(current_token, 'jobs', 50)])
    st.subheader('Managed firewall blocks')
    display_rows([{k: v[k] for k in ['ip', 'state', 'reason', 'applied_at', 'expires_at']} for v in current_store.query(current_token, 'blocks', 50)])


telemetry()

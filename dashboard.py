import streamlit as st
from security_store import AccessDenied
from ui_common import get_store

st.set_page_config(page_title='Sentinel IDS', page_icon=':material/shield:', layout='wide')
store = get_store()
st.session_state.setdefault('auth_token', '')
actor = None
try:
    if st.session_state['auth_token']:
        actor = store.actor(st.session_state['auth_token'])
except AccessDenied:
    st.session_state['auth_token'] = ''

if actor is None:
    st.title('SENTINEL IDS', anchor=False)
    st.caption('Explainable intrusion detection | Research, monitoring and response')
    with st.container(border=True):
        if not store.has_users():
            st.subheader('Create the first owner account')
            st.write('Set up this local workspace with your own credentials. There is no default password.')
            with st.form('bootstrap', clear_on_submit=True):
                name = st.text_input('Full name', key='bootstrap_name')
                email = st.text_input('Email', key='bootstrap_email')
                password = st.text_input('Password', type='password', key='bootstrap_password')
                confirm = st.text_input('Confirm password', type='password', key='bootstrap_confirm')
                submit = st.form_submit_button('Create owner account', type='primary')
            if submit:
                try:
                    if password != confirm:
                        raise ValueError('Passwords do not match.')
                    st.session_state['auth_token'] = store.bootstrap(name, email, password)
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
        else:
            login_tab, signup_tab = st.tabs(['Sign in', 'Sign up'])
            with login_tab:
                st.subheader('Welcome back')
                with st.form('login', clear_on_submit=True):
                    email = st.text_input('Email', key='login_email')
                    password = st.text_input('Password', type='password', key='login_password')
                    submit = st.form_submit_button('Sign in', type='primary')
                if submit:
                    try:
                        st.session_state['auth_token'] = store.login(email, password)
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))
            with signup_tab:
                st.subheader('Join this workspace')
                st.caption('Analyst registrations need owner approval. Admin and additional owner accounts require an invitation.')
                with st.form('signup', clear_on_submit=True):
                    name = st.text_input('Full name', key='signup_name')
                    email = st.text_input('Email', key='signup_email')
                    password = st.text_input('Password', type='password', key='signup_password')
                    confirm = st.text_input('Confirm password', type='password', key='signup_confirm')
                    role = st.selectbox('Requested role', ['analyst', 'admin', 'owner'], key='signup_role')
                    invitation = st.text_input('Invitation token (if supplied)', type='password', key='signup_invitation')
                    submit = st.form_submit_button('Create account')
                if submit:
                    try:
                        if password != confirm:
                            raise ValueError('Passwords do not match.')
                        status = store.signup(name, email, password, role, invitation)
                        st.success('Account created. ' + ('Sign in to continue.' if status == 'active' else 'Ask an owner to approve your registration.'))
                    except ValueError as exc:
                        st.error(str(exc))
    st.caption('Local accounts use individual salted password hashes and expiring, server-validated sessions.')
    st.stop()

with st.sidebar:
    st.title('SENTINEL', anchor=False)
    st.caption('IDS framework')
    st.write(actor['name'])
    st.badge(actor['role'].upper(), color='blue')
    if st.button('Sign out', icon=':material/logout:', key='logout'):
        try:
            store.logout(st.session_state['auth_token'])
        except AccessDenied:
            pass
        for key in list(st.session_state):
            del st.session_state[key]
        st.rerun()

workspace = [
    st.Page('app_pages/overview.py', title='Overview', icon=':material/dashboard:', default=True),
    st.Page('app_pages/research.py', title='Research models', icon=':material/science:'),
    st.Page('app_pages/traffic.py', title='Upload and analyze', icon=':material/upload_file:'),
    st.Page('app_pages/live.py', title='Live monitor and response', icon=':material/security:'),
    st.Page('app_pages/reports.py', title='PDF reports', icon=':material/picture_as_pdf:'),
]
account = [st.Page('app_pages/account.py', title='My account', icon=':material/person:')]
if actor['role'] == 'owner':
    account.append(st.Page('app_pages/users.py', title='Users and access', icon=':material/manage_accounts:'))
navigation = st.navigation({'Workspace': workspace, 'Account': account})
navigation.run()

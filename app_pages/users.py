import streamlit as st
from ui_common import context, display_rows

store, token, actor = context({'owner'})
st.title('Users and access')
st.caption('Invite trusted users, approve analyst registrations and manage roles.')
users = store.users(token)
display_rows(users)
with st.container(border=True):
    st.subheader('Create an invitation')
    with st.form('invitation', clear_on_submit=True):
        email = st.text_input('Invite email', key='invite_email')
        role = st.selectbox('Role', ['analyst', 'admin', 'owner'], key='invite_role')
        submit = st.form_submit_button('Create invitation')
    if submit:
        try:
            invitation = store.invite(token, email, role)
            st.code(invitation, language=None)
            st.success(f'Give this token to {email}. It is bound to that email and role, expires in 48 hours, and can be used once.')
        except ValueError as exc:
            st.error(str(exc))
with st.container(border=True):
    st.subheader('Approve or update an account')
    options = {f"{v['email']} ({v['role']}, {v['status']})": v for v in users}
    with st.form('update_user'):
        selected = st.selectbox('Account', list(options), key='user_account')
        role = st.selectbox('New role', ['analyst', 'admin', 'owner'], key='new_role')
        status = st.selectbox('Account status', ['active', 'pending', 'disabled'], key='new_status')
        submit = st.form_submit_button('Apply account changes')
    if submit:
        try:
            if selected not in options:
                raise ValueError('Invalid account selection.')
            store.update_user(token, options[selected]['id'], role, status)
            st.success('Account updated. Existing sessions for that account were revoked.')
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))
with st.expander('Audit trail'):
    display_rows(store.query(token, 'audit', 100))

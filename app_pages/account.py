import streamlit as st
from ui_common import context

store, token, actor = context()
st.title('My account')
st.write(f"**{actor['name']}** | {actor['email']} | {actor['role'].upper()}")
with st.form('password_change', clear_on_submit=True):
    old = st.text_input('Current password', type='password', key='old_password')
    new = st.text_input('New password', type='password', key='new_password')
    confirm = st.text_input('Confirm new password', type='password', key='new_password_confirm')
    submit = st.form_submit_button('Change password')
if submit:
    try:
        if new != confirm:
            raise ValueError('Passwords do not match.')
        store.change_password(token, old, new)
        for key in list(st.session_state):
            del st.session_state[key]
        st.rerun()
    except ValueError as exc:
        st.error(str(exc))

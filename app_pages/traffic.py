import pandas as pd
import streamlit as st
from experiment import predict
from ui_common import context, experiment_select, model_select, report_button

store, token, actor = context()
st.title('Upload and analyze')
st.caption('Classify CSV flow records with your trained real-data model. Uploaded records are historical observations, not live packet capture.')
folder, results = experiment_select()
model, novelty, bundle = model_select(folder, results)
uploaded = st.file_uploader('Traffic CSV', type='csv', key='traffic_csv')
if uploaded is not None and st.button('Analyze traffic', type='primary'):
    try:
        frame = pd.read_csv(uploaded)
        frame.columns = frame.columns.str.strip()
        if not 1 <= len(frame) <= 5000:
            raise ValueError('Upload between 1 and 5,000 flow records per analysis.')
        output = predict(bundle, frame)
        if 'remote_ip' in frame:
            output['remote_ip'] = frame.remote_ip.fillna('').astype(str).to_numpy()
        else:
            output['remote_ip'] = ''
        records = output.to_dict('records')
        for i, record in enumerate(records):
            record['features'] = frame.iloc[i][bundle['features']].to_dict()
            record['metadata'] = {'filename': uploaded.name, 'experiment': folder.name, 'model': model, 'novelty': novelty}
        store.save_upload(token, records)
        st.session_state['traffic_analysis'] = {'records': records, 'filename': uploaded.name, 'experiment': folder.name, 'model': model, 'novelty': novelty}
    except Exception as exc:
        st.error(str(exc))
analysis = st.session_state.get('traffic_analysis')
if analysis:
    rows = analysis['records']
    st.success(f"Classified {len(rows):,} flows from {analysis['filename']}.")
    visible = pd.DataFrame(rows).drop(columns=['features', 'metadata'])
    st.dataframe(visible, alt='Predictions and anomaly scores from the uploaded CSV')
    st.download_button('Download predictions', visible.to_csv(index=False), 'sentinel_predictions.csv', 'text/csv')
    payload = {'title': 'Traffic analysis report', 'scope': f"Uploaded CSV: {analysis['filename']}; {len(rows):,} records; {analysis['experiment']} / {analysis['model'].upper()} / {analysis['novelty']}.",
               'predictions': rows, 'limitations': ['Uploaded traffic is not proof of an ongoing attack.',
                  'The model was trained on class-capped benchmark samples. Verify flagged traffic before blocking an address.',
                  'Remote IP metadata is supplied by the upload and is not independently authenticated.'],
               'references': ['Model provenance: data/*_provenance.json; measured results: outputs/real_report/.']}
    report_button(store, token, payload, key='traffic_pdf')

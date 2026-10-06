import pandas as pd
import streamlit as st
from ui_common import context, experiment_select, model_select, load_test, benchmark_payload, report_button
from experiment import predict
from explain import explain_details

store, token, actor = context()
st.title('Research models')
folder, results = experiment_select()
model, novelty, bundle = model_select(folder, results)
entry = results['metrics'][model]
metrics = entry.get('novelty_comparison', {}).get(novelty, entry)
with st.container(horizontal=True):
    st.metric('Binary F1', f"{metrics['binary_f1']:.3f}", border=True)
    st.metric('Open-set macro F1', f"{metrics['macro_f1']:.3f}", border=True)
    st.metric('Benign false positive rate', f"{metrics['benign_false_positive_rate']:.1%}", border=True)
    recall = metrics.get('unseen_attack_detection_recall')
    st.metric('Unseen attack recall', f'{recall:.1%}' if recall is not None else 'N/A', border=True)
comparison = {}
for key, item in results['metrics'].items():
    values = item.get('novelty_comparison', {}).get(novelty, item)
    comparison[key.upper()] = {k: values.get(k) for k in ['binary_f1', 'macro_f1', 'benign_false_positive_rate', 'unseen_attack_detection_recall', 'unknown_routing_recall']}
st.dataframe(pd.DataFrame(comparison).T, alt='Measured model comparison for the selected novelty detector')
st.image(str(folder / f'{model}_confusion.png'), alt='Confusion matrix for the primary novelty detector')
st.caption(f"Confusion image uses the primary detector: {results['novelty_model']}.")
path = folder / 'test_data.joblib'
test = load_test(str(path), path.stat().st_mtime_ns)
frame = test.head(100)
st.subheader('Inspect held-out traffic')
st.dataframe(predict(bundle, frame), alt='Predictions for the first hundred held-out test records')
row = st.number_input('Record to explain (zero-based)', 0, len(frame) - 1, 0, key='explanation_row')
target = st.segmented_control('Explanation target', ['Classifier probability', 'Novelty anomaly score'], default='Classifier probability', key='explanation_target')
if st.button('Generate SHAP explanation', key='explain'):
    try:
        label, contributions, details = explain_details(bundle, frame.iloc[[int(row)]], bundle['explanation_background'], novelty=target == 'Novelty anomaly score')
        st.session_state['current_explanation'] = {'experiment': folder.name, 'model': model, 'novelty': novelty,
                                                  'contributions': contributions.to_dict('records'), **details}
    except Exception as exc:
        st.error(str(exc))
explanation = st.session_state.get('current_explanation', {})
if (explanation.get('experiment'), explanation.get('model'), explanation.get('novelty')) == (folder.name, model, novelty):
    st.write(f"Output: {explanation['explained_output']} | Base: {explanation['base_value']:.4f} | Output value: {explanation['model_output']:.4f}")
    st.bar_chart(pd.DataFrame(explanation['contributions']).set_index('feature'), alt='SHAP feature contributions for the inspected flow')
payload = benchmark_payload(results, actor, model, novelty)
if explanation.get('experiment') == folder.name and explanation.get('model') == model and explanation.get('novelty') == novelty:
    payload['explanation'] = explanation
report_button(store, token, payload, key='research_pdf')

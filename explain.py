"""SHAP for supervised probabilities; novelty scoring requires a separate explanation."""
import numpy as np
import pandas as pd


def explain_record(bundle, record, background):
    label, table, metadata = explain_details(bundle, record, background)
    return label, table


def explain_details(bundle, record, background, novelty=False):
    import shap
    prep = bundle['preprocessor']
    row = prep.transform(record[bundle['features']])
    base = prep.transform(background[bundle['features']].head(40))
    names = prep.get_feature_names_out()
    probabilities = bundle['classifier'].predict_proba(row)
    target = int(probabilities[0].argmax())
    model_function = (lambda z: -bundle['novelty'].score_samples(z)) if novelty else bundle['classifier'].predict_proba
    # Model-agnostic permutation SHAP supports tree, SVM and neural baselines.
    explainer = shap.Explainer(model_function, base,
                               algorithm='permutation', feature_names=names, seed=42)
    values = explainer(row, max_evals=2 * len(names) + 1)
    contributions = values.values[0] if novelty else values.values[0, :, target]
    baseline = float(values.base_values[0] if novelty else values.base_values[0, target])
    output = float(model_function(row)[0] if novelty else probabilities[0, target])
    error = abs(baseline + float(contributions.sum()) - output)
    if not np.isfinite(contributions).all() or error > 1e-4:
        raise ValueError(f'SHAP failed finite/additivity validation (error={error}).')
    table = pd.DataFrame({'feature': names, 'SHAP contribution': contributions})
    table = table.iloc[np.argsort(-np.abs(contributions))].reset_index(drop=True)
    label = 'anomaly_score' if novelty else str(bundle['classes'][target])
    return label, table, {'explained_output': label, 'base_value': baseline,
                          'model_output': output, 'contribution_sum': float(contributions.sum()),
                          'additivity_absolute_error': error, 'finite_values': True,
                          'background_rows': len(base), 'background_source': 'training only',
                          'algorithm': 'permutation', 'max_evals': 2 * len(names) + 1}

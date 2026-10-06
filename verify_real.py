"""Check the persisted real-data models, splits, explanations and predictions."""
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from experiment import DROP, predict
from prepare_real_data import sha256


def main():
    expected_models = {'rf', 'svm', 'xgb', 'cnn', 'lstm', 'gru'}
    reports = []
    for path in sorted(Path('outputs').glob('*real/results.json')):
        report = json.loads(path.read_text(encoding='utf-8'))
        folder = path.parent
        assert report['status'] == 'complete' and not report['synthetic_demo']
        assert set(report['metrics']) == expected_models
        assert set(report['novelty_detectors']) == {'iforest', 'ocsvm'}
        assert not set(report['train_classes']) & set(report['holdout'])
        splits = {k: set(v) for k, v in report['split_indices'].items()}
        assert not (splits['train'] & splits['test'] | splits['train'] & splits['validation'] | splits['test'] & splits['validation'])
        assert sum(map(len, splits.values())) == report['data_provenance']['subset_rows']
        assert not {c.lower() for c in report['feature_columns']} & DROP
        assert sha256(report['arguments']['csv'][0]) == report['data_provenance']['subset_sha256']
        test = joblib.load(folder / 'test_data.joblib')['test_features']
        assert len(test) == report['split_rows']['test']
        models_checked, explanations_checked = 0, 0
        for model in sorted(expected_models):
            for novelty in report['novelty_detectors']:
                bundle = joblib.load(folder / f'{model}_{novelty}.joblib')
                actual = predict(bundle, test)
                saved = pd.read_csv(folder / f'{model}_{novelty}_predictions.csv')
                assert list(actual.prediction) == list(saved.prediction)
                assert np.allclose(actual.known_model_confidence, saved.known_model_confidence)
                assert np.isfinite(actual.anomaly_score).all()
                z = bundle['preprocessor'].transform(test.head(20))
                probabilities = bundle['classifier'].predict_proba(z)
                assert probabilities.shape[1] == len(bundle['classes'])
                assert np.isfinite(probabilities).all() and np.allclose(probabilities.sum(axis=1), 1., atol=1e-6)
                models_checked += 1
            checks = report['shap_checks'][model]
            assert len(checks) == 3
            for check in checks:
                assert check['finite_values'] and check['additivity_absolute_error'] < 1e-4
                assert check['background_source'] == 'training only'
                assert (folder / f'{model}_shap_record_{check["test_position"]}.csv').exists()
                explanations_checked += 1
        for detector in ['iforest', 'ocsvm']:
            assert report['novelty_shap_checks'][detector]['additivity_absolute_error'] < 1e-4
        result = {'dataset': report['dataset'], 'persisted_model_detector_pairs_checked': models_checked,
                  'test_rows': len(test), 'supervised_shap_records_checked': explanations_checked,
                  'novelty_shap_checks': 2, 'split_and_metadata_checks': 'passed', 'status': 'passed'}
        reports.append(result)
        print(result, flush=True)
    assert len(reports) == 2
    out = Path('outputs/real_report')
    out.mkdir(exist_ok=True)
    (out / 'verification.json').write_text(json.dumps(reports, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()

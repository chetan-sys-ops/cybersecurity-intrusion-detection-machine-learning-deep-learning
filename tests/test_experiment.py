import numpy as np
import pandas as pd
import pytest
from experiment import demo_data, load_data, preprocessor, split_data


def test_holdout_and_splits_are_disjoint(tmp_path):
    path = tmp_path / 'data.csv'
    demo_data().to_csv(path, index=False)
    x, y = load_data([path])
    tx, vx, ex, ty, vy, ey = split_data(x, y, ['Exploits'], 42)
    assert 'Exploits' not in set(ty) | set(vy)
    assert 'Exploits' in set(ey)
    assert not (set(tx.index) & set(vx.index) | set(tx.index) & set(ex.index) | set(vx.index) & set(ex.index))
    assert len(tx) + len(vx) + len(ex) == len(x)


def test_preprocessing_does_not_fit_test_values():
    train = pd.DataFrame({'n': [0., 2.], 'protocol': ['tcp', 'tcp']})
    prep = preprocessor(train).fit(train)
    transformed = prep.transform(pd.DataFrame({'n': [100.], 'protocol': ['unseen']}))
    assert transformed[0, 0] == 99
    assert np.isfinite(transformed).all()


def test_duplicates_and_label_leakage(tmp_path):
    path = tmp_path / 'data.csv'
    pd.DataFrame({'id': [1, 2, 3], 'bytes': [7, 7, 9], 'label': [0, 0, 1], 'attack_cat': ['Normal', 'Normal', 'DoS']}).to_csv(path, index=False)
    x, y = load_data([path])
    assert list(x) == ['bytes']
    assert len(x) == 2
    assert 'Benign' in set(y)


def test_invalid_holdout_is_rejected():
    data = demo_data()
    with pytest.raises(ValueError, match='Unknown held-out'):
        split_data(data.drop(columns='attack_cat'), data.attack_cat, ['Typo'], 42)


def test_capture_metadata_is_excluded(tmp_path):
    path = tmp_path / 'data.csv'
    pd.DataFrame({'bytes': [1., 2., 3.], 'label': ['Benign', 'DoS', 'DoS'],
                  'source_file': ['normal.csv', 'attack.csv', 'attack.csv'],
                  'source_row': [0, 1, 2], 'timestamp': ['a', 'b', 'c']}).to_csv(path, index=False)
    x, y = load_data([path])
    assert list(x) == ['bytes']


@pytest.mark.parametrize('kind', ['cnn', 'lstm', 'gru'])
def test_neural_training_probabilities_and_serialization(kind, tmp_path):
    import joblib
    from deep_models import TorchClassifier
    rng = np.random.default_rng(42)
    x = rng.normal(size=(32, 6))
    y = np.array([0, 1] * 16)
    model = TorchClassifier(kind, 6, 2, 42, epochs=2)
    model.fit(x[:24], y[:24], validation=(x[24:], y[24:]))
    probabilities = model.predict_proba(x[24:])
    assert np.isfinite(probabilities).all()
    assert np.allclose(probabilities.sum(axis=1), 1.)
    assert 1 <= model.best_epoch <= 2
    path = tmp_path / 'neural.joblib'
    joblib.dump(model, path)
    assert np.allclose(probabilities, joblib.load(path).predict_proba(x[24:]))

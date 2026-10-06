"""Reproducible open-set IDS experiments. Demo data are synthetic, never research evidence."""
import argparse
import hashlib
import json
import platform
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix, f1_score, roc_auc_score, accuracy_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler, FunctionTransformer
from sklearn.svm import OneClassSVM, SVC
from preprocessing_utils import signed_log

BENIGN = {'normal', 'benign', '0'}
DROP = {'id', 'label', 'attack_cat', 'attack', 'srcip', 'dstip', 'source ip',
        'destination ip', 'flow id', 'timestamp', 'src_ip', 'dst_ip',
        'source_file', 'source_row', 'capture_day', 'difficulty', 'is_attack', 'binary_label'}


def demo_data(seed=42, n=1600):
    rng = np.random.default_rng(seed)
    labels = rng.choice(['Benign', 'DoS', 'Reconnaissance', 'Exploits'], n,
                        p=[.5, .2, .2, .1])
    severity = np.array([{'Benign': 0, 'DoS': 3, 'Reconnaissance': 1.5,
                          'Exploits': 5}[x] for x in labels])
    return pd.DataFrame({'duration': rng.lognormal(severity / 3, .6),
                         'bytes': rng.lognormal(5 + severity, .8),
                         'packets': rng.poisson(8 + severity * 15),
                         'protocol': rng.choice(['tcp', 'udp', 'icmp'], n),
                         'attack_cat': labels})


def load_data(paths, label=None):
    frames = [pd.read_csv(p, low_memory=False) for p in paths]
    for frame in frames:
        frame.columns = frame.columns.str.strip()
    frame = pd.concat(frames, ignore_index=True)
    label = label or next((c for c in ['attack_cat', 'Label', 'label'] if c in frame), None)
    if label is None or label not in frame:
        raise ValueError('Specify --label with the attack-category column name.')
    frame = frame.dropna(subset=[label]).copy()
    frame[label] = frame[label].astype(str).str.strip()
    frame.loc[frame[label].str.lower().isin(BENIGN), label] = 'Benign'
    # Remove duplicates before splitting; conflicting labels are rejected.
    features = [c for c in frame if c != label and c.lower() not in DROP]
    if not features:
        raise ValueError('No feature columns remain.')
    if frame.groupby(features, dropna=False)[label].nunique().gt(1).any():
        raise ValueError('Identical feature rows have conflicting labels; resolve them first.')
    frame = frame.drop_duplicates(subset=features)
    x = frame[features].replace([np.inf, -np.inf], np.nan)
    # Parse numeric strings, including datasets exported with padded column values.
    for c in x.select_dtypes(include=['object', 'string']):
        converted = pd.to_numeric(x[c], errors='coerce')
        if converted.notna().sum() == x[c].notna().sum():
            x[c] = converted
        else:
            x[c] = x[c].fillna('__missing__').astype(str).str.strip()
    return x, frame[label]


def split_data(x, y, holdout, seed):
    if 'Benign' not in set(y):
        raise ValueError('Dataset must contain Normal/Benign records.')
    absent = set(holdout) - set(y)
    if absent:
        raise ValueError(f'Unknown held-out classes: {sorted(absent)}')
    if 'Benign' in holdout:
        raise ValueError('Benign cannot be held out.')
    novel = y.isin(holdout)
    known_x, known_y = x.loc[~novel], y.loc[~novel]
    train_x, rest_x, train_y, rest_y = train_test_split(
        known_x, known_y, test_size=.4, stratify=known_y, random_state=seed)
    val_x, test_x, val_y, test_y = train_test_split(
        rest_x, rest_y, test_size=.5, stratify=rest_y, random_state=seed)
    return train_x, val_x, pd.concat([test_x, x.loc[novel]]), train_y, val_y, pd.concat([test_y, y.loc[novel]])


def preprocessor(x, log_numeric=False):
    numeric = list(x.select_dtypes(include='number').columns)
    categorical = [c for c in x if c not in numeric]
    numeric_steps = [('impute', SimpleImputer(strategy='median', keep_empty_features=True))]
    if log_numeric:
        numeric_steps.append(('log', FunctionTransformer(signed_log, feature_names_out='one-to-one')))
    numeric_steps.append(('scale', StandardScaler()))
    return ColumnTransformer([
        ('numeric', Pipeline(numeric_steps), numeric),
        ('category', Pipeline([('impute', SimpleImputer(strategy='most_frequent', keep_empty_features=True)),
                               ('encode', OneHotEncoder(handle_unknown='ignore', sparse_output=False))]), categorical)
    ])


def classifier(name, seed, dimensions, classes, epochs=20, batch_size=256, patience=5):
    if name == 'rf':
        return RandomForestClassifier(n_estimators=160, class_weight='balanced', random_state=seed, n_jobs=-1)
    if name == 'svm':
        return SVC(C=2, probability=True, class_weight='balanced', random_state=seed)
    if name == 'xgb':
        from xgboost import XGBClassifier
        return XGBClassifier(n_estimators=150, max_depth=5, random_state=seed, n_jobs=2)
    if name in ['cnn', 'lstm', 'gru']:
        from deep_models import TorchClassifier
        return TorchClassifier(name, dimensions, classes, seed, epochs, batch_size, patience)
    raise ValueError(f'Unsupported model: {name}')


def novelty_scores(bundle, transformed):
    return -bundle['novelty'].score_samples(transformed)


def predict(bundle, frame):
    missing = set(bundle['features']) - set(frame)
    if missing:
        raise ValueError(f'Missing required features: {sorted(missing)}')
    z = bundle['preprocessor'].transform(frame[bundle['features']].replace([np.inf, -np.inf], np.nan))
    probabilities = bundle['classifier'].predict_proba(z)
    known = bundle['classes'][probabilities.argmax(axis=1)]
    anomaly = novelty_scores(bundle, z)
    novel = (known == 'Benign') & (anomaly > bundle['threshold'])
    result = np.where(novel, 'Unknown', known)
    return pd.DataFrame({'prediction': result, 'known_model_prediction': known,
                         'known_model_confidence': probabilities.max(axis=1),
                         'anomaly_score': anomaly, 'novelty_flag': anomaly > bundle['threshold']})


def evaluate(truth, result):
    binary_truth = np.asarray(truth) != 'Benign'
    binary_pred = result.prediction.to_numpy() != 'Benign'
    return {'macro_f1': float(f1_score(truth, result.prediction, average='macro', zero_division=0)),
            'binary_accuracy': float(accuracy_score(binary_truth, binary_pred)),
            'binary_precision': float(precision_score(binary_truth, binary_pred, zero_division=0)),
            'binary_recall': float(recall_score(binary_truth, binary_pred, zero_division=0)),
            'binary_f1': float(f1_score(binary_truth, binary_pred, zero_division=0)),
            'benign_false_positive_rate': float(binary_pred[~binary_truth].mean()) if (~binary_truth).any() else None,
            'report': classification_report(truth, result.prediction, output_dict=True, zero_division=0)}


def run(args):
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    if args.demo:
        csv = out / 'synthetic_demo.csv'
        demo_data(args.seed).to_csv(csv, index=False)
        paths = [str(csv)]
    else:
        paths = args.csv
        if not paths:
            raise ValueError('Provide --csv or --demo.')
    x, y = load_data(paths, args.label)
    tx, vx, ex, ty, vy, ey = split_data(x, y, args.holdout, args.seed)
    prep = preprocessor(tx, getattr(args, 'log_numeric', False))
    tz = prep.fit_transform(tx)
    vz, ez = prep.transform(vx), prep.transform(ex)
    classes = np.array(sorted(ty.unique()))
    if len(classes) < 2:
        raise ValueError('Training requires Benign and at least one known attack class.')
    # Novelty model sees ONLY benign training traffic. Threshold sees ONLY validation benign traffic.
    detector_names = ['iforest', 'ocsvm'] if args.novelty == 'both' else [args.novelty]
    detectors = {}
    for detector_name in detector_names:
        detector = (IsolationForest(n_estimators=150, random_state=args.seed, n_jobs=-1)
                    if detector_name == 'iforest' else OneClassSVM(nu=.05, gamma='scale'))
        detector.fit(tz[ty.to_numpy() == 'Benign'])
        threshold = float(np.quantile(-detector.score_samples(vz[vy.to_numpy() == 'Benign']), 1 - args.fpr))
        detectors[detector_name] = (detector, threshold)
        print(f'{detector_name} fit on {int((ty == "Benign").sum())} benign training records; threshold={threshold:.6f}', flush=True)
    detector, threshold = detectors[detector_names[0]]
    truth = ey.where(~ey.isin(args.holdout), 'Unknown')
    summaries = {}
    shap_checks = {}
    validation_encoded = pd.Categorical(vy, categories=classes).codes
    # Persist inputs/splits before lengthy training, so interrupted runs remain traceable.
    manifest = {'synthetic_demo': args.demo, 'dataset': getattr(args, 'dataset', None),
                'seed': args.seed, 'holdout': args.holdout, 'status': 'running',
                'split_rows': {'train': len(tx), 'validation': len(vx), 'test': len(ex)},
                'split_class_counts': {'train': ty.value_counts().to_dict(), 'validation': vy.value_counts().to_dict(), 'test': ey.value_counts().to_dict()},
                'split_indices': {'train': tx.index.tolist(), 'validation': vx.index.tolist(), 'test': ex.index.tolist()},
                'train_classes': classes.tolist(), 'feature_columns': list(x),
                'threshold_target_fpr': args.fpr, 'threshold': threshold,
                'novelty_model': detector_names[0], 'novelty_detectors': detector_names,
                'thresholds': {k: v[1] for k, v in detectors.items()},
                'python': platform.python_version(), 'sklearn': sklearn.__version__,
                'inputs': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths},
                'arguments': vars(args), 'metrics': summaries, 'shap_checks': shap_checks}
    provenance = getattr(args, 'provenance', None)
    if provenance:
        manifest['data_provenance'] = json.loads(Path(provenance).read_text(encoding='utf-8'))
    joblib.dump({'test_features': ex, 'test_labels': ey}, out / 'test_data.joblib')
    def checkpoint():
        (out / 'results.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    checkpoint()
    for name in args.models:
        start = time.perf_counter()
        print(f'Training {name}: {len(tx)} rows, {tz.shape[1]} features, {len(classes)} known classes...', flush=True)
        model = classifier(name, args.seed, tz.shape[1], len(classes), getattr(args, 'epochs', 20), getattr(args, 'batch_size', 256), getattr(args, 'patience', 5))
        encoded = pd.Categorical(ty, categories=classes).codes
        if name in ['cnn', 'lstm', 'gru']:
            model.fit(tz, encoded, validation=(vz, validation_encoded))
            (out / f'{name}_training_history.json').write_text(json.dumps(model.history, indent=2), encoding='utf-8')
        else:
            model.fit(tz, encoded)
        training_seconds = time.perf_counter() - start
        bundle = {'preprocessor': prep, 'classifier': model, 'novelty': detector,
                  'threshold': threshold, 'classes': classes, 'features': list(x.columns),
                  'demo': args.demo, 'model': name, 'holdout': args.holdout,
                  'explanation_background': tx.sample(n=min(40, len(tx)), random_state=args.seed)}
        result = predict(bundle, ex)
        metrics = evaluate(truth, result)
        baseline = classes[model.predict_proba(ez).argmax(axis=1)]
        baseline_result = pd.DataFrame({'prediction': baseline})
        metrics['supervised_only'] = evaluate(truth, baseline_result)
        metrics['known_only_macro_f1'] = float(f1_score(ey[~ey.isin(args.holdout)], baseline[~ey.isin(args.holdout)], average='macro', zero_division=0))
        unseen = ey.isin(args.holdout).to_numpy()
        metrics['unseen_attack_detection_recall'] = float((result.prediction[unseen] != 'Benign').mean()) if unseen.any() else None
        metrics['unknown_routing_recall'] = float((result.prediction[unseen] == 'Unknown').mean()) if unseen.any() else None
        metrics['seconds'] = time.perf_counter() - start
        metrics['training_seconds'] = training_seconds
        if name in ['cnn', 'lstm', 'gru']:
            metrics['epochs_completed'] = len(model.history)
            metrics['best_validation_epoch'] = model.best_epoch
        result['true_attack'] = ey.to_numpy()
        result['open_set_truth'] = truth.to_numpy()
        result.to_csv(out / f'{name}_predictions.csv', index=False)
        joblib.dump(bundle, out / f'{name}.joblib')
        summaries[name] = metrics
        metrics['novelty_comparison'] = {}
        for novelty_name, (other_detector, other_threshold) in detectors.items():
            other_bundle = dict(bundle, novelty=other_detector, threshold=other_threshold)
            alternative = predict(other_bundle, ex)
            alternative_metrics = evaluate(truth, alternative)
            alternative_metrics['unseen_attack_detection_recall'] = float((alternative.prediction[unseen] != 'Benign').mean()) if unseen.any() else None
            alternative_metrics['unknown_routing_recall'] = float((alternative.prediction[unseen] == 'Unknown').mean()) if unseen.any() else None
            flagged = alternative.novelty_flag.to_numpy()
            alternative_metrics['standalone_novelty_attack_recall'] = float(flagged[ey.to_numpy() != 'Benign'].mean())
            alternative_metrics['standalone_novelty_unseen_recall'] = float(flagged[unseen].mean()) if unseen.any() else None
            alternative_metrics['standalone_novelty_benign_fpr'] = float(flagged[ey.to_numpy() == 'Benign'].mean())
            metrics['novelty_comparison'][novelty_name] = alternative_metrics
            alternative['true_attack'] = ey.to_numpy()
            alternative.to_csv(out / f'{name}_{novelty_name}_predictions.csv', index=False)
            joblib.dump(other_bundle, out / f'{name}_{novelty_name}.joblib')
        checkpoint()
        plot_confusion(truth, result.prediction, out / f'{name}_confusion.png', args.demo)
        print(f'{name}: binary F1={metrics["binary_f1"]:.4f}, macro F1={metrics["macro_f1"]:.4f}', flush=True)
        if getattr(args, 'shap_records', 0):
            from explain import explain_details
            selected = []
            for mask in [(ey == 'Benign'), (~ey.isin(args.holdout) & (ey != 'Benign')), ey.isin(args.holdout)]:
                indices = np.flatnonzero(mask.to_numpy())
                if len(indices):
                    selected.append(int(indices[0]))
            shap_checks[name] = []
            for i in selected[:args.shap_records]:
                label, contributions, details = explain_details(bundle, ex.iloc[[i]], bundle['explanation_background'])
                contributions.to_csv(out / f'{name}_shap_record_{i}.csv', index=False)
                details.update({'test_position': i, 'test_index': int(ex.index[i]), 'true_attack': str(ey.iloc[i]), 'prediction': str(result.prediction.iloc[i])})
                shap_checks[name].append(details)
            print(f'{name}: SHAP verified on {len(shap_checks[name])} real test records.', flush=True)
            checkpoint()
        if args.cross_csv:
            cx, cy = load_data(args.cross_csv, args.cross_label)
            cross = predict(bundle, cx)
            cross_truth = cy.where(cy.isin(classes), 'Unknown')
            summaries[name]['external_evaluation'] = evaluate(cross_truth, cross)
            cross['true_attack'] = cy.to_numpy()
            cross.to_csv(out / f'{name}_external_predictions.csv', index=False)
    if getattr(args, 'shap_records', 0):
        from explain import explain_details
        position = int(np.flatnonzero(ey.isin(args.holdout).to_numpy())[0]) if ey.isin(args.holdout).any() else 0
        manifest['novelty_shap_checks'] = {}
        for novelty_name, (other_detector, other_threshold) in detectors.items():
            other_bundle = dict(bundle, novelty=other_detector, threshold=other_threshold)
            label, contributions, details = explain_details(other_bundle, ex.iloc[[position]], bundle['explanation_background'], novelty=True)
            contributions.to_csv(out / f'{novelty_name}_anomaly_shap.csv', index=False)
            details.update({'true_attack': str(ey.iloc[position]), 'threshold': other_threshold, 'test_position': position})
            manifest['novelty_shap_checks'][novelty_name] = details
    manifest['status'] = 'complete'
    checkpoint()
    print(f'Artifacts saved to {out.resolve()}', flush=True)


def plot_confusion(truth, prediction, path, demo):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from sklearn.metrics import ConfusionMatrixDisplay
    labels = sorted(set(truth) | set(prediction))
    fig, ax = plt.subplots(figsize=(max(9, len(labels)), max(7, len(labels) * .8)))
    ConfusionMatrixDisplay(confusion_matrix(truth, prediction, labels=labels), display_labels=labels).plot(ax=ax, xticks_rotation=45, colorbar=False)
    ax.set_title('SYNTHETIC DEMO' if demo else 'Held-out test confusion matrix')
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', nargs='+')
    parser.add_argument('--label')
    parser.add_argument('--demo', action='store_true')
    parser.add_argument('--holdout', nargs='+', default=['Exploits'])
    parser.add_argument('--models', nargs='+', choices=['rf', 'svm', 'xgb', 'cnn', 'lstm', 'gru'], default=['rf', 'svm'])
    parser.add_argument('--novelty', choices=['iforest', 'ocsvm', 'both'], default='iforest')
    parser.add_argument('--fpr', type=float, default=.05)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--output', default='outputs/experiment')
    parser.add_argument('--cross-csv', nargs='+')
    parser.add_argument('--cross-label')
    parser.add_argument('--dataset')
    parser.add_argument('--provenance')
    parser.add_argument('--epochs', type=int, default=20)
    parser.add_argument('--batch-size', type=int, default=256)
    parser.add_argument('--patience', type=int, default=5)
    parser.add_argument('--log-numeric', action='store_true')
    parser.add_argument('--shap-records', type=int, default=0)
    args = parser.parse_args()
    if not 0 < args.fpr < 1:
        parser.error('--fpr must be between 0 and 1')
    run(args)

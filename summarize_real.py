"""Build a report from measured artifacts, never from assumed or fabricated values."""
import json
from pathlib import Path
import pandas as pd


def main():
    rows, validations = [], []
    for path in sorted(Path('outputs').glob('*real/results.json')):
        report = json.loads(path.read_text(encoding='utf-8'))
        if report['status'] != 'complete':
            raise ValueError(f'Incomplete experiment: {path}')
        dataset = report['dataset']
        for model, metrics in report['metrics'].items():
            for novelty, measured in metrics['novelty_comparison'].items():
                rows.append({'dataset': dataset, 'model': model, 'novelty': novelty,
                             'records': report['data_provenance']['subset_rows'],
                             'train_rows': report['split_rows']['train'], 'test_rows': report['split_rows']['test'],
                             'binary_f1': measured['binary_f1'], 'macro_f1': measured['macro_f1'],
                             'benign_false_positive_rate': measured['benign_false_positive_rate'],
                             'unseen_attack_detection_recall': measured['unseen_attack_detection_recall'],
                             'unknown_routing_recall': measured['unknown_routing_recall'],
                             'training_seconds': metrics['training_seconds'],
                             'shap_records_checked': len(report['shap_checks'].get(model, []))})
            for check in report['shap_checks'].get(model, []):
                validations.append({'dataset': dataset, 'model': model, **check})
    if not rows:
        raise ValueError('No completed real-data experiments found.')
    out = Path('outputs/real_report')
    out.mkdir(exist_ok=True)
    table = pd.DataFrame(rows)
    table.to_csv(out / 'model_comparison.csv', index=False)
    pd.DataFrame(validations).to_csv(out / 'shap_validation.csv', index=False)
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    figure, axes = plt.subplots(1, 2, figsize=(14, 5))
    for axis, dataset in zip(axes, table.dataset.unique()):
        subset = table[(table.dataset == dataset) & (table.novelty == 'iforest')]
        axis.bar(subset.model.str.upper(), subset.binary_f1, color='#2563eb', label='Binary F1')
        axis.set_ylim(0, 1)
        axis.set_ylabel('Binary F1')
        axis.set_title(dataset + ' — sampled real data')
    figure.tight_layout()
    figure.savefig(out / 'binary_f1_comparison.png', dpi=160)
    plt.close(figure)
    figure, axes = plt.subplots(1, 2, figsize=(14, 5))
    for axis, dataset in zip(axes, table.dataset.unique()):
        subset = table[(table.dataset == dataset) & (table.novelty == 'iforest')]
        axis.bar(subset.model.str.upper(), subset.unseen_attack_detection_recall, color='#d97706')
        axis.set_ylim(0, 1)
        axis.set_ylabel('Held-out Bot attack detection recall')
        axis.set_title(dataset + ' — unseen attack results')
    figure.tight_layout()
    figure.savefig(out / 'unseen_attack_recall.png', dpi=160)
    plt.close(figure)
    lines = ['# Measured real benchmark results', '',
             'Real CIC-IDS2017 and CSE-CIC-IDS2018 records, using fixed 12-feature projections.',
             'Seed 42; known classes split 60/20/20, and all selected Bot records held out for test.',
             'Each sampled subset caps benign traffic at 10,000 and each attack class at 3,000.',
             'The source normalized data were already capped per label and source file.',
             'These are one-seed, sampled, random-split verification runs; not full-dataset results.', '',
             '| Dataset | Model | Novelty | Binary F1 | Macro F1 | Benign FPR | Unseen attack recall | Unknown routing recall |',
             '|---|---|---|---:|---:|---:|---:|---:|']
    for row in rows:
        lines.append(f"| {row['dataset']} | {row['model'].upper()} | {row['novelty']} | {row['binary_f1']:.4f} | {row['macro_f1']:.4f} | {row['benign_false_positive_rate']:.4f} | {row['unseen_attack_detection_recall']:.4f} | {row['unknown_routing_recall']:.4f} |")
    lines += ['', '![Binary F1 comparison](binary_f1_comparison.png)', '', '![Unseen attack detection recall](unseen_attack_recall.png)', '',
              'The held-out Bot family has low attack detection recall in these runs. Aggregate binary F1 must not be treated as proof of effective novel attack detection. Neural models also show substantial benign false positive rates under this configuration.', '',
              'SHAP contribution CSVs and additivity checks are saved for benign, known-attack and held-out attack records for each classifier. Novelty SHAP explains anomaly scores separately.', '',
              'CNN/LSTM/GRU operate on ordered tabular feature vectors; this is not evidence of temporal sequence learning.',
              'Rare classes have very few test records. Label ambiguity, dataset sampling, projection, random split and the selected held-out family constrain these results.',
              'CIC-IDS2017 was acquired through a redistribution mirror; CSE-CIC-IDS2018 source files came from the public publisher AWS bucket.',
              'All inherited raw source hashes and normalized CSV hashes were verified before subset preparation.', '',
              'See data/*_provenance.json and each experiment results.json for exact counts, hashes, thresholds, split indices and cleaning decisions.']
    (out / 'REAL_DATA_RESULTS.md').write_text('\n'.join(lines), encoding='utf-8')
    print(table.to_string(index=False))


if __name__ == '__main__':
    main()

"""Verify existing benchmark provenance and export reproducible real-data subsets."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

DATASETS = {
    'CICIDS2017': ('cicids2017', 'https://www.unb.ca/cic/datasets/ids-2017.html',
                  'https://huggingface.co/datasets/c01dsnap/CIC-IDS2017'),
    'CSE-CIC-IDS2018': ('cse-cic-ids2018', 'https://www.unb.ca/cic/datasets/ids-2018.html',
                       's3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/'),
}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def prepare(source, destination, dataset, cap, benign_cap, seed, verify_raw):
    raw_folder, official, acquisition = DATASETS[dataset]
    manifest_path = source / f'{dataset}.manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    normalized = source / f'{dataset}.csv'
    print(f'Verifying {dataset} normalized data...', flush=True)
    if sha256(normalized) != manifest['output_sha256']:
        raise ValueError(f'{dataset}: normalized CSV does not match its source manifest.')
    checks = []
    if verify_raw:
        for entry in manifest['sources']:
            path = source / 'raw' / raw_folder / entry['file']
            print(f'Verifying raw source: {entry["file"]}', flush=True)
            if path.stat().st_size != entry['size'] or sha256(path) != entry['sha256']:
                raise ValueError(f'Source checksum mismatch: {path}')
            checks.append(entry['file'])
    frame = pd.read_csv(normalized, low_memory=False)
    features = manifest['features']
    if len(frame) != manifest['output_rows']:
        raise ValueError('Source row count mismatch.')
    input_counts = frame.label.value_counts().to_dict()
    frame[features] = frame[features].apply(pd.to_numeric, errors='coerce')
    invalid = ~np.isfinite(frame[features].to_numpy()).all(axis=1)
    frame = frame.loc[~invalid].copy()
    # Metadata must never distinguish duplicate feature vectors or influence models.
    groups = frame.groupby(features, dropna=False, sort=False).label.transform('nunique')
    ambiguous = groups.gt(1)
    ambiguous_count = int(ambiguous.sum())
    frame = frame.loc[~ambiguous]
    before_dedup = len(frame)
    frame = frame.drop_duplicates(subset=features)
    duplicate_count = before_dedup - len(frame)
    cleaned_counts = frame.label.value_counts().to_dict()
    # Very small classes cannot support a reproducible three-way stratified split.
    excluded_classes = {k: int(v) for k, v in cleaned_counts.items() if v < 10}
    frame = frame.loc[~frame.label.isin(excluded_classes)]
    chosen = []
    for label, group in frame.groupby('label', sort=True):
        limit = benign_cap if label == 'Benign' else cap
        chosen.append(group.sample(n=min(limit, len(group)), random_state=seed))
    subset = pd.concat(chosen).sample(frac=1, random_state=seed).reset_index(drop=True)
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / f'{dataset}_real_subset.csv'
    subset[features + ['label']].to_csv(output, index=False)
    subset[[c for c in ['source_file', 'source_row', 'timestamp'] if c in subset]].to_csv(
        destination / f'{dataset}_row_provenance.csv', index=False)
    report = {
        'dataset': dataset, 'synthetic': False, 'official_description': official,
        'acquisition_source': acquisition, 'normalized_source': str(normalized),
        'normalized_sha256': manifest['output_sha256'], 'prior_preparation': manifest,
        'verified_raw_source_files': checks, 'features': features,
        'feature_selection': 'Fixed 12-column projection inherited from source preparation; no label-based feature selection.',
        'normalization_input_rows': manifest['input_rows'],
        'normalized_input_rows': len(pd.read_csv(normalized, usecols=['label'])),
        'input_class_counts': input_counts, 'invalid_rows_removed': int(invalid.sum()),
        'ambiguous_feature_rows_removed': ambiguous_count,
        'duplicate_feature_rows_removed': duplicate_count,
        'classes_excluded_fewer_than_10_rows': excluded_classes,
        'cleaned_class_counts': cleaned_counts,
        'sampling': {'method': 'seeded uniform sampling within each cleaned class', 'seed': seed,
                     'attack_class_cap': cap, 'benign_class_cap': benign_cap,
                     'full_dataset_evaluation': False,
                     'note': 'This changes class prevalence; prior normalized data were already capped per source/label.'},
        'subset_rows': len(subset), 'subset_class_counts': subset.label.value_counts().to_dict(),
        'subset_sha256': sha256(output),
    }
    (destination / f'{dataset}_provenance.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(f'{dataset}: {len(subset)} real rows exported; counts={report["subset_class_counts"]}', flush=True)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--destination', type=Path, default=Path('data'))
    parser.add_argument('--cap', type=int, default=3000)
    parser.add_argument('--benign-cap', type=int, default=10000)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--verify-raw', action='store_true')
    args = parser.parse_args()
    for dataset in DATASETS:
        prepare(args.source, args.destination, dataset, args.cap, args.benign_cap, args.seed, args.verify_raw)

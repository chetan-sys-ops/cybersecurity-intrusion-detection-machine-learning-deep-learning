"""Generate a real benchmark report preview without creating a production account."""
import json
from pathlib import Path
from pdf_reports import build_report


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    report = json.loads((root / 'outputs/cicids2017_real/results.json').read_text(encoding='utf-8'))
    metrics = []
    for model, entry in report['metrics'].items():
        for novelty, values in entry['novelty_comparison'].items():
            metrics.append(dict(values, model=model, novelty=novelty))
    content = build_report({'title': 'Real benchmark research report', 'report_id': 'CIC2017-REAL-PREVIEW',
        'analyst': 'Sentinel system validation', 'role': 'Report preview - no production account',
        'scope': 'CIC-IDS2017; 34,947 real sampled records; 12 input features; seed 42; Bot held out entirely for test. Six classifiers and two novelty detectors.',
        'metrics': metrics, 'limitations': [
            'This is a class-capped, one-seed, random-split baseline, not full-dataset evaluation.',
            'Held-out Bot detection is low. Aggregate binary F1 does not establish effective novel attack detection.',
            'Neural models process tabular feature order, not chronological flow sequences.',
            'The source normalized data were already sampled per source and label. All inherited raw and normalized hashes were verified.',
            'This report contains measured benchmark results, not live packet detections or claims of applied firewall rules.'],
        'references': ['https://www.unb.ca/cic/datasets/ids-2017.html',
                       'Acquisition: c01dsnap/CIC-IDS2017 redistribution on Hugging Face.',
                       'Exact counts, hashes and preparation: data/CICIDS2017_provenance.json.',
                       'Model metrics and SHAP checks: outputs/cicids2017_real/results.json.']})
    output = root / 'output/pdf/Sentinel_Real_Benchmark_Report.pdf'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(content)
    print(output)

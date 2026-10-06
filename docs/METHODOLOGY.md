# Dissertation methodology and experiment plan

Suggested title: Explainable Hybrid Intrusion Detection for Known and Unseen Network Attacks.

Research questions:
- Does a benign-trained novelty gate improve attack recall over a supervised baseline?
- What false positive cost accompanies that improvement?
- Which held-out attack families remain difficult?
- Which features influence supervised predictions, and are explanations stable?
- How much performance changes across documented environments with compatible features?

## Required experiments

Implemented real-data runs compare Random Forest, SVM, XGBoost, CNN, LSTM and GRU under
identical splits on sampled CIC-IDS2017 and CSE-CIC-IDS2018 data. Compare Isolation Forest and One-Class SVM novelty
gates. Hold out each sufficiently populated attack family in turn and repeat five seeds.
Use validation-only tuning; retain untouched test partitions until final evaluation.
Vary the validation target false positive rate (1%, 5%, 10%) for an ablation.

Report macro F1, binary F1, per-class precision/recall, benign false positive rate,
unseen attack detection recall, unknown routing recall, confusion matrices and runtime.
Report seed-level values and mean/standard deviation; consider bootstrap confidence
intervals. Do not claim statistical significance without an appropriate paired analysis.
The supplied CLI records baseline known-class macro F1 and hybrid metrics; extended
statistical analysis and validation search are dissertation work to perform on real data.

## Leakage and generalization

The current random split is a baseline, not evidence of deployment generalization.
Related traffic from the same capture can appear across random partitions even after
exact duplicates are removed. Stronger evaluation needs capture/day/group splits,
official benchmark partitions and explicit checks for flow and host overlap.
Address dataset imbalance, high-cardinality categories, schema inconsistencies and
deployment drift. One-hot encoding is dense; large CIC datasets may require substantial
RAM or a documented sampling/sparse representation strategy. SVM and kernel SHAP may
be slow. Do not silently sample data and present it as a full-dataset experiment.

## Explainability analysis

Inspect representative true positives, false positives, missed attacks and held-out
attacks. SHAP contributions concern the supervised model output. They are associations,
not causal explanations. The default background consists of at most 40 seeded samples
from training records and is saved in each model bundle. For publication analysis,
compare backgrounds and explanation stability. Separate novelty-score SHAP checks
are implemented for both detectors. LIME comparison remains a research extension.

## Dissertation chapters

1. Introduction: problem, scope, research questions and objectives.
2. Literature review: benchmark IDS, open-set detection and explainability, with verified citations.
3. Methodology: dataset provenance, cleaning, splits, models, hybrid rule and metrics.
4. Implementation: modules, reproducibility, interface and experiment artifacts.
5. Results: real measured tables, plots, ablations, limitations and failure examples.
6. Conclusion: supported contributions, deployment constraints and future work.

## Current real-data runs

The checked protocol uses 34,947 CIC-IDS2017 records and 36,351 CSE-CIC-IDS2018 records,
fixed 12-feature projections inherited from source preparation, seed 42 and Bot as
the held-out family. Each cleaned class is uniformly sampled to at most 3,000 attack
or 10,000 benign records. Original normalization already used a per-source/label cap.
Rows with conflicting labels on identical feature vectors and exact duplicates are
removed before sampling and splitting. Classes with fewer than ten remaining records
are excluded and listed in provenance. Source-file names, source row numbers and
timestamps are metadata, never features. Signed log1p precedes train-fitted scaling.

Neural models restore their best validation-loss weights. These runs check all six
models; they are not exhaustive tuning, multi-seed, full-corpus or temporal studies.
Measured tables are saved in outputs/real_report/REAL_DATA_RESULTS.md. The two datasets
have different feature sets and have not been used as a direct cross-dataset test.

## Dataset references

- Sharafaldin, I., Lashkari, A. H., and Ghorbani, A. A. (2018). Toward Generating a New
  Intrusion Detection Dataset and Intrusion Traffic Characterization. ICISSP.
  https://www.unb.ca/cic/datasets/ids-2017.html
- CSE and Canadian Institute for Cybersecurity. CSE-CIC-IDS2018 on AWS.
  https://www.unb.ca/cic/datasets/ids-2018.html

Use publisher-requested citations and acquisition provenance in the dissertation.
This file distinguishes implemented baseline runs from the remaining research plan.

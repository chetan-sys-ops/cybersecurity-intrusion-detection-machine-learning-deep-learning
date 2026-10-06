# Measured real benchmark results

Real CIC-IDS2017 and CSE-CIC-IDS2018 records, using fixed 12-feature projections.
Seed 42; known classes split 60/20/20, and all selected Bot records held out for test.
Each sampled subset caps benign traffic at 10,000 and each attack class at 3,000.
The source normalized data were already capped per label and source file.
These are one-seed, sampled, random-split verification runs; not full-dataset results.

| Dataset | Model | Novelty | Binary F1 | Macro F1 | Benign FPR | Unseen attack recall | Unknown routing recall |
|---|---|---|---:|---:|---:|---:|---:|
| CICIDS2017 | RF | iforest | 0.8742 | 0.7799 | 0.0690 | 0.0350 | 0.0350 |
| CICIDS2017 | RF | ocsvm | 0.8744 | 0.7799 | 0.0680 | 0.0350 | 0.0350 |
| CICIDS2017 | SVM | iforest | 0.8746 | 0.6990 | 0.0795 | 0.0350 | 0.0350 |
| CICIDS2017 | SVM | ocsvm | 0.8749 | 0.6991 | 0.0765 | 0.0350 | 0.0350 |
| CICIDS2017 | XGB | iforest | 0.8766 | 0.7731 | 0.0700 | 0.0350 | 0.0350 |
| CICIDS2017 | XGB | ocsvm | 0.8768 | 0.7731 | 0.0690 | 0.0350 | 0.0350 |
| CICIDS2017 | CNN | iforest | 0.8693 | 0.6801 | 0.1145 | 0.0350 | 0.0350 |
| CICIDS2017 | CNN | ocsvm | 0.8698 | 0.6803 | 0.1115 | 0.0350 | 0.0350 |
| CICIDS2017 | LSTM | iforest | 0.8222 | 0.5563 | 0.3660 | 0.0407 | 0.0130 |
| CICIDS2017 | LSTM | ocsvm | 0.8234 | 0.5561 | 0.3755 | 0.0407 | 0.0130 |
| CICIDS2017 | GRU | iforest | 0.8269 | 0.5753 | 0.4500 | 0.1146 | 0.0089 |
| CICIDS2017 | GRU | ocsvm | 0.8262 | 0.5752 | 0.4525 | 0.1146 | 0.0089 |
| CSE-CIC-IDS2018 | RF | iforest | 0.7061 | 0.7895 | 0.1555 | 0.0237 | 0.0117 |
| CSE-CIC-IDS2018 | RF | ocsvm | 0.7064 | 0.7898 | 0.1605 | 0.0267 | 0.0147 |
| CSE-CIC-IDS2018 | SVM | iforest | 0.6959 | 0.6936 | 0.0785 | 0.0157 | 0.0110 |
| CSE-CIC-IDS2018 | SVM | ocsvm | 0.6999 | 0.6956 | 0.0765 | 0.0283 | 0.0237 |
| CSE-CIC-IDS2018 | XGB | iforest | 0.7307 | 0.7789 | 0.1230 | 0.1037 | 0.0110 |
| CSE-CIC-IDS2018 | XGB | ocsvm | 0.7293 | 0.7784 | 0.1245 | 0.1010 | 0.0083 |
| CSE-CIC-IDS2018 | CNN | iforest | 0.7094 | 0.7003 | 0.5305 | 0.0697 | 0.0040 |
| CSE-CIC-IDS2018 | CNN | ocsvm | 0.7147 | 0.7033 | 0.5345 | 0.0890 | 0.0233 |
| CSE-CIC-IDS2018 | LSTM | iforest | 0.7081 | 0.6496 | 0.5730 | 0.0900 | 0.0003 |
| CSE-CIC-IDS2018 | LSTM | ocsvm | 0.7081 | 0.6498 | 0.5680 | 0.0897 | 0.0000 |
| CSE-CIC-IDS2018 | GRU | iforest | 0.6708 | 0.5664 | 0.7880 | 0.0153 | 0.0037 |
| CSE-CIC-IDS2018 | GRU | ocsvm | 0.6771 | 0.5696 | 0.7850 | 0.0350 | 0.0233 |

![Binary F1 comparison](binary_f1_comparison.png)

![Unseen attack detection recall](unseen_attack_recall.png)

The held-out Bot family has low attack detection recall in these runs. Aggregate binary F1 must not be treated as proof of effective novel attack detection. Neural models also show substantial benign false positive rates under this configuration.

SHAP contribution CSVs and additivity checks are saved for benign, known-attack and held-out attack records for each classifier. Novelty SHAP explains anomaly scores separately.

CNN/LSTM/GRU operate on ordered tabular feature vectors; this is not evidence of temporal sequence learning.
Rare classes have very few test records. Label ambiguity, dataset sampling, projection, random split and the selected held-out family constrain these results.
CIC-IDS2017 was acquired through a redistribution mirror; CSE-CIC-IDS2018 source files came from the public publisher AWS bucket.
All inherited raw source hashes and normalized CSV hashes were verified before subset preparation.

See data/*_provenance.json and each experiment results.json for exact counts, hashes, thresholds, split indices and cleaning decisions.
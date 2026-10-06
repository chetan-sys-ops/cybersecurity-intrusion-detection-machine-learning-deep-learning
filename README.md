# Sentinel IDS

**Explainable hybrid intrusion detection for known and unseen network attacks.**

An M.Tech dissertation project combining real benchmark experiments, SHAP explanations,
role-based accounts, Windows live monitoring, operator-controlled firewall response,
and branded PDF reports in a navy-and-cyan dashboard.

## Features

- Compare Random Forest, SVM, XGBoost, CNN, bidirectional LSTM, and bidirectional GRU.
- Detect anomalies with benign-trained Isolation Forest and One-Class SVM.
- Explain supervised predictions and novelty scores with SHAP.
- Analyze uploaded flow records and download CSV/PDF results.
- Register and sign in as Owner, Admin, or Analyst with server-side permission checks.
- Capture Windows IPv4 TCP/UDP headers and classify aggregated flow windows.
- Request and verify inbound/outbound IP blocks, unblock addresses, and track response states.
- Manage users, invitations, approvals, and account audit records.

## Technology stack

| Area | Technology |
|---|---|
| Language | Python 3.12 |
| Dashboard | Streamlit; native widgets and theme |
| Data processing | NumPy, pandas, scikit-learn |
| Supervised ML | scikit-learn Random Forest/SVM; XGBoost |
| Neural models | PyTorch CNN, bidirectional LSTM and GRU |
| Novelty detection | Isolation Forest, One-Class SVM |
| Explainability | SHAP |
| Identity and state | SQLite; salted PBKDF2 password hashes; hashed session tokens |
| Live capture | Native Windows raw IPv4 sockets; psutil |
| Response | PowerShell NetSecurity / Windows Firewall |
| PDF generation and verification | ReportLab, pypdf, PyMuPDF |
| Testing | pytest, Streamlit AppTest |

Predictions come from the models listed above. No LLM or OpenAI API key is required.

## Quick start on Windows

Install **Python 3.12** with the Windows Python launcher. Clone your GitHub repository
or download its ZIP, then open PowerShell in the extracted project directory.

### Install dependencies

Double-click `setup.bat`, or run:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install torch==2.5.1 --index-url https://download.pytorch.org/whl/cpu
```

PyTorch is installed separately for neural models. `requirements-lock.txt` records the
tested local environment as a reproduction reference.

### Prepare artifacts

The existing local installation already has trained real-data artifacts. A **fresh
GitHub clone includes prepared benchmark CSVs and Git LFS model bundles**:
install Git LFS and run `git lfs pull` after cloning to retrieve model binaries. Account
state and user reports are excluded. To retrain, run `run_real.bat`.

For a synthetic smoke test only, run `demo.bat`. This creates `outputs/demo` and does
not provide real-data evidence. Live classification requires the real CIC-IDS2017
Random Forest + Isolation Forest bundle.

### Launch Sentinel

```powershell
.\dashboard.bat
```

Open **http://127.0.0.1:8501** and keep the dashboard terminal open. On a new
installation, create the first Owner account. There is no default password.

### Enable live monitoring

1. Double-click `run_live_admin.bat` and approve Windows UAC.
2. The administrator agent runs in the background. An already-connected agent is reused.
3. Refresh **Live monitor and response** in the dashboard.
4. As Owner or Admin, select the active IPv4 interface and click **Start packet capture**.
5. Review classifications before requesting a block for a specific remote IP.

Launching the agent alone does not start capture. The dashboard stays unprivileged.
Windows capture/firewall features are unavailable on other operating systems.

## Accounts and permissions

| Capability | Owner | Admin | Analyst |
|---|:---:|:---:|:---:|
| Research, uploads, SHAP, PDFs | Yes | Yes | Yes |
| View live traffic and response history | Yes | Yes | Yes |
| Start/stop capture and block/unblock IPs | Yes | Yes | No |
| Invite users, approve registrations, change roles | Yes | No | No |
| View account audit trail | Yes | No | No |

Public Analyst registrations require Owner approval. Admin and additional Owner
registrations require email-and-role-bound invitations. Passwords must be 12–128
characters. Role/status changes revoke existing sessions; the last active Owner is
protected from disabling or demotion.

Accounts are local SQLite identities. The app binds to loopback by default and is not
configured for public hosting or external SSO. See the
[access and response guide](docs/SENTINEL_UPGRADE.md) for authentication details.

## Real datasets

| Benchmark | Prepared sampled records | Numeric features | Held-out attack |
|---|---:|---:|---|
| CIC-IDS2017 | 34,947 | 12 | Bot |
| CSE-CIC-IDS2018 | 36,351 | 12 | Bot |

These counts describe prepared local subsets, not full datasets. Different feature
sets are used for each benchmark, which is evaluated independently. Official sources:
[CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) and
[CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html).
Follow the providers' access, attribution, and redistribution terms.

CIC-IDS2017 inputs came from the `c01dsnap/CIC-IDS2017` Hugging Face redistribution;
CSE-CIC-IDS2018 inputs came from the publisher's public AWS bucket. Manifests under
`data/*_provenance.json` document hashes, inherited normalization, cleaning, sampling,
and feature projection. Local hash consistency does not independently authenticate a mirror.

`prepare_real_data.py` expects previously normalized inputs and their preparation
manifests. It is not a downloader or universal raw CICFlowMeter CSV importer. With
these inputs available, substitute their actual directory below:

```powershell
.\.venv\Scripts\python.exe prepare_real_data.py --source 'C:\path\to\normalized-inputs' --destination data --verify-raw
.\run_real.bat
```

`run_real.bat` trains six classifiers with two novelty detectors on both benchmarks
and regenerates summaries. **It overwrites the corresponding experiment folders.**
Real-data tests and research views require the generated artifacts.

## Evaluation protocol

- Known classes use a seeded 60/20/20 train/validation/test split; seed 42.
- Selected Bot traffic appears exclusively in test data.
- Imputation, signed log transformation, scaling, and SHAP backgrounds use training data.
- Novelty detectors fit benign training records; thresholds use the 95th percentile
  of benign validation anomaly scores.
- The hybrid preserves known attack predictions and routes supervised Benign predictions
  to Unknown when the novelty threshold is exceeded.
- Neural models process ordered tabular features, not chronological traffic sequences.

Prepared subsets cap attack classes at 3,000 records and Benign at 10,000. Upstream
normalized inputs were already sampled; larger subset caps do not restore the raw
corpus. See [methodology and planned experiments](docs/METHODOLOGY.md).

## Results and limitations

Generated comparisons are in `outputs/real_report/REAL_DATA_RESULTS.md` and
`model_comparison.csv`. Experiment folders contain model bundles, predictions, metrics,
confusion matrices, split indices, thresholds, provenance, and neural training histories.

Current experiments are one-seed, sampled, random-row-split baselines. Held-out Bot
recall is low, and some neural models have high benign false-positive rates. Aggregate
F1 does not establish effective unseen-attack detection. Related flows can cross random
split boundaries. Repeat seeds, attack families, and capture/day splits before broad claims.

SHAP checks are explanation spot checks, not causal evidence or a stability study.
Classifier probabilities are not calibrated hybrid confidence. Unknown flags do not
prove zero-day attacks.

Live features use an experimental five-second flow adapter that differs from full
CICFlowMeter extraction. Benchmark metrics do not validate live deployment accuracy.
Automatic threat blocking is not enabled.

## Firewall response and troubleshooting

Blocks target one remote IP in both directions on this Windows host and affect
subsequent traffic. They do not protect every device on the network. Loopback, local
interfaces, default gateways, and unsupported address categories are protected.

Requests are shown as **queued**, **running**, **applied**, or **failed**. Applied status
requires confirmation of both firewall rules. Expiration requires the agent to keep
running; rules can persist past their intended expiry when it stops. Use
`remove_sentinel_blocks.bat` for project-specific emergency cleanup.

| Symptom | Action |
|---|---|
| Window closes after UAC | The agent runs in the background; refresh Live monitor. |
| Agent connected but no packets | Select the active IPv4 interface and start capture. |
| Agent still offline | Refresh the page; inspect `runtime/agent.log`. |
| Models missing after cloning | Prepare real inputs and run `run_real.bat`, or use `demo.bat` for synthetic testing. |
| Block remains after agent stops | Run `remove_sentinel_blocks.bat` and approve UAC. |

## PDF reports

Generate branded downloads from **Research models**, **Upload and analyze**, or
**PDF reports**. Reports include measured metrics, optional SHAP contributions,
traffic source types, and response states. Files are saved in `outputs/reports/`;
report generation is audited.

## Project structure

```text
dashboard.py                 Authentication and navigation
app_pages/                   Research, traffic, response, reports, accounts
security_store.py            SQLite identities, sessions, audit, response jobs
experiment.py                Training, evaluation, hybrid inference
deep_models.py               CNN, LSTM, and GRU implementations
explain.py                   SHAP explanations
prepare_real_data.py         Provenance-aware subset preparation
live_agent.py                Administrator-run capture/response agent
firewall_control.py          Verified firewall operations and job handling
windows_firewall.ps1         Project-scoped inbound/outbound rules
pdf_reports.py               Branded PDF generation
data/                        Provenance manifests and prepared benchmark CSVs
docs/                        Methodology and operational guide
tests/                       Model, authentication, dashboard, agent, PDF tests
outputs/                     Research artifacts; model bundles stored with Git LFS
runtime/                     Accounts, telemetry, logs; excluded from Git
```

## Verification

With dependencies and required real artifacts present:

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q
.\.venv\Scripts\python.exe verify_real.py
.\.venv\Scripts\python.exe -m pip check
```

The integrated suite passed **36 tests** during development. Firewall state tests use
a fake adapter and do not prove real packet dropping. A running administrator-agent
heartbeat was verified on the development Windows host. Capture accuracy and actual
packet-blocking effectiveness require separate controlled validation.

## Publishing to GitHub

Commit source, tests, configuration, documentation, and appropriate provenance manifests.
`.gitignore` excludes virtual environments, runtime databases/logs, user reports,
backups, and Streamlit secrets. Benchmark outputs and prepared CSVs are included. Review staged files before pushing:
telemetry and reports can contain sensitive addresses and account information.
Load only trusted local joblib bundles, which can execute Python objects when loaded.

The project code is available under the [MIT License](LICENSE). Dataset content remains
subject to the original providers' terms and attribution requirements.

## References

- [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html)
- [Windows Firewall rule API](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule)
- [Windows raw IPv4 capture](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall)


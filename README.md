# 🛡️ SafeNet AI — Intelligent Phishing URL Detection & Threat Scoring Platform

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#-technologies-used)
[![Framework](https://img.shields.io/badge/Framework-Flask-green.svg)](#-web-application--dashboard-architecture)
[![ML Engine](https://img.shields.io/badge/ML-Scikit--Learn-orange.svg)](#-machine-learning-pipeline--training-v2)
[![Dataset](https://img.shields.io/badge/Dataset-PhiUSIIL-purple.svg)](#-dataset-overview)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](#-license)

**SafeNet AI** is a fast, lightweight, and explainable cybersecurity machine-learning platform designed to detect phishing URLs and evaluate web threat risks in real time. 

Unlike traditional security scanners that suffer from network overhead and anti-analysis evasion (e.g., DNS cloaking, dynamic redirects, SSL certificate scraping, and WHOIS query rate-limiting), SafeNet AI operates **strictly on URL lexical, structural, and information-theoretic features**. The platform classifies incoming URLs, generates a calibrated **0–100 Risk Score**, maps threats to distinct severity tiers, and delivers plain-language threat explanations alongside actionable defense recommendations.

---

## 📑 Table of Contents

- [Key Technical Highlights](#-key-technical-highlights)
- [System Architecture](#-system-architecture)
- [Zero-Latency Feature Extraction](#-zero-latency-feature-extraction)
- [Dataset Overview](#-dataset-overview)
- [Machine Learning Pipeline & Training (V2)](#-machine-learning-pipeline--training-v2)
- [Decision Boundaries & Risk Calibration](#-decision-boundaries--risk-calibration)
- [Validation & Quality Assurance](#-validation--quality-assurance)
- [Web Application & Dashboard Architecture](#-web-application--dashboard-architecture)
- [Directory Structure](#-directory-structure)
- [Installation & Quickstart](#-installation--quickstart)
- [Running Tests & Benchmarks](#-running-tests--benchmarks)
- [Technologies Used](#-technologies-used)
- [Roadmap](#-roadmap)
- [License](#-license)

---

## ⚡ Key Technical Highlights

- **100% Offline & Network-Independent:** Zero DNS queries, zero WHOIS lookups, and zero live HTTP/SSL requests. Guarantees sub-millisecond feature extraction and total immunity to network latency or network-level blocking.
- **Protocol & Invariant Normalization:** Custom parsing engine that strips protocol artifacts (`http://` vs. `https://`), `www.` prefixes, and trailing root slashes so benign variants map to identical feature vectors.
- **Shannon Entropy Analysis:** Computes per-character bit-level Shannon entropy across both the full URL and isolated hostnames to identify algorithmically generated domains (DGA) and randomized obfuscation patterns.
- **200-Tree Balanced Random Forest:** Trained with balanced class weighting and Gini impurity on the benchmark **PhiUSIIL Phishing URL Dataset** (235,000+ records) with Out-of-Bag (OOB) validation.
- **Calibrated Three-Tier Probability Banding:** Converts continuous model probabilities into decisive operational states: `Legitimate` ($<30\%$), `Suspicious` ($30\% - 69.99\%$), and `Phishing` ($\ge 70\%$).
- **Explainable Cybersecurity:** Composes human-readable diagnostic summaries explaining *why* a URL was flagged (e.g., IP-based hosting, suspicious TLD, excessive subdomains, or high-risk credential keywords).

---

## 🏗️ System Architecture

```
                  ┌────────────────────────────────────────┐
Incoming URL ───► │      fast_feature_extractor.py         │
                  └───────────────────┬────────────────────┘
                                      │
              ┌───────────────────────┴───────────────────────┐
              ▼                                               ▼
   [Normalization & Cleaning]                      [Feature Calculation]
   • Strip scheme (http/https)                     • Bit-level Shannon Entropy
   • Normalize www / root slash                    • Subdomain depth & length
   • Multi-label public suffix resolution          • Digits, hyphens, special chars
                                                   • IP host & Suspicious TLD check
                                                   • Credential keyword matching
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │   9-Dimensional Vector    │
                        └─────────────┬─────────────┘
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │   safenet_model_v2.pkl    │  Random Forest (200 Trees)
                        └─────────────┬─────────────┘
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │  Probability Calibration  │  predict.py
                        └─────────────┬─────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              ▼                       ▼                       ▼
      [0 - 29.99%]              [30 - 69.99%]             [70 - 100%]
       Legitimate                 Suspicious                Phishing
      (Risk: Low)              (Risk: Med/High)          (Risk: Critical)
              │                       │                       │
              └───────────────────────┼───────────────────────┘
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │     Flask Web Engine      │ ◄── app.py
                        └─────────────┬─────────────┘
                                      │
              ┌───────────────────────┴───────────────────────┐
              ▼                                               ▼
    [Interactive Threat View]                     [SQLite Telemetry Store]
    • 0–100 Threat Meter Score                    • Scan History & Timestamps
    • Diagnostic Reasoning Card                   • Threat-Level Aggregations
    • Actionable Safety Advice                    • Distribution Charts
```

---

## 🔍 Zero-Latency Feature Extraction

Feature extraction is orchestrated by `fast_feature_extractor.py`. The pipeline extracts a rich set of structural attributes and isolates the primary **9-dimensional model feature vector** (`MODEL_FEATURES`):

### The 9 Core Model Features

| # | Feature Name | Description | Threat Indicator / Rationale |
|---|--------------|-------------|------------------------------|
| 1 | `hostname_length` | Total character count of normalized host | Phishing domains often use extended deceptive names |
| 2 | `has_ip_address` | Binary flag ($1$ if host is IPv4/IPv6, else $0$) | Direct IP usage bypasses DNS reputation filters |
| 3 | `subdomain_depth` | Hierarchical label count above registrable domain | Deep nesting (e.g., `paypal.com.verify.attacker.xyz`) |
| 4 | `hostname_entropy` | Shannon entropy in bits per character | Detects randomized/DGA character distributions |
| 5 | `hostname_digit_count` | Number of numeric characters in host | Obfuscation and spoofed service identifiers |
| 6 | `hostname_hyphen_count` | Number of `-` characters in host | Common in brand-spoofing (`secure-login-update`) |
| 7 | `hostname_special_char_count`| Count of non-alphanumeric, non-dot characters | Obfuscated host representations |
| 8 | `has_suspicious_tld` | Flag for high-abuse TLDs (`.xyz`, `.top`, `.tk`, etc.) | High concentration of disposable scam registrations |
| 9 | `hostname_suspicious_keyword_count` | Density of targeted authentication tokens | Matches keywords (`login`, `verify`, `banking`, etc.) |

### Information-Theoretic Entropy Formula
Shannon entropy is computed dynamically over character frequency distributions:
$$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
Where $P(x_i)$ is the probability of character $x_i$ appearing within the string. High entropy indicates pseudo-random character generation often used in malicious disposable subdomains.

---

## 📊 Dataset Overview

The training pipeline is configured for the **PhiUSIIL Phishing URL Dataset**, a modern benchmark containing over 235,000 verified legitimate and phishing URLs.

- **Deduplication:** Automatic removal of duplicate raw samples before vectorization.
- **Data Integrity:** Verification of required columns (`URL`, `label`), imputation of non-finite/infinite values (`np.inf` $\to 0$, `NaN` $\to 0$).
- **Partitioning:** Stratified 80/20 train/test split ensuring balanced representation across both classes.

---

## 🤖 Machine Learning Pipeline & Training (V2)

The training orchestration resides in `train.py`.

### Hyperparameter Specifications (`RF_PARAMS`)

```python
RF_PARAMS = {
    "n_estimators": 200,          # Ensemble size for robust variance reduction
    "criterion": "gini",           # Fast Gini impurity evaluation
    "max_depth": None,             # Fully grown trees regularized by leaf constraints
    "min_samples_split": 5,        # Minimum samples required to split internal node
    "min_samples_leaf": 2,         # Minimum samples per terminal leaf
    "max_features": "sqrt",        # Random feature subset selection per split
    "bootstrap": True,             # Bagging enabled
    "oob_score": True,             # Out-of-Bag generalization assessment
    "class_weight": "balanced",    # Inverse-frequency weighting to prevent majority bias
    "n_jobs": -1,                  # Multi-threaded parallel processing across all cores
    "random_state": 42             # Deterministic pipeline reproducibility
}
```

### Serialized Artifact (`model/safenet_model_v2.pkl`)
Upon evaluation, `train.py` persists a versioned `joblib` bundle containing:
- The fitted `RandomForestClassifier` estimator.
- The strictly ordered `EXPECTED_FEATURES` list.
- Full training configuration parameters and metadata.
- Validation metrics (Accuracy, Precision, Recall, F1, ROC-AUC, OOB Score).
- Protocol-independence flags.

---

## 🎯 Decision Boundaries & Risk Calibration

SafeNet AI avoids raw binary outputs in favor of a calibrated, risk-tiered architecture:

```
Probability Output (p)
├─ [0.00%  - 29.99%] ──► LEGITIMATE  (Green  - Low Risk)
├─ [30.00% - 69.99%] ──► SUSPICIOUS  (Amber  - Manual Review / Heightened Caution)
└─ [70.00% - 100.0%] ──► PHISHING    (Red    - Critical Threat)
```

### Risk Explanation & Advisory Logic
When a URL scores $\ge 30\%$, the inference engine cross-references feature activations with human-readable heuristics:
- **IP Address Detection:** *"The URL utilizes a raw IP address instead of a domain name, commonly used to evade domain reputation blocklists."*
- **Entropy & Randomness:** *"Abnormally high character entropy detected in the hostname, indicating machine-generated or obfuscated naming."*
- **Targeted Keywords:** *"Identified high-risk credential keywords ('verify', 'login', 'banking') embedded within an untrusted apex domain."*

---

## 🧪 Validation & Quality Assurance

The codebase includes targeted automated testing suites to ensure consistency, invariant robustness, and real-world classification fidelity.

### 1. Invariant & Threshold Unit Tests (`test_prediction_thresholds.py`)
- **Boundary Verification:** Asserts that probability bounds ($0\%$, $29.99\%$, $30\%$, $69.99\%$, $70\%$, $100\%$) trigger expected classification states.
- **Normalization Invariance:** Proves that apex domains (`https://google.com`), `www` additions (`https://www.google.com/`), and query string additions produce identical host-level feature inputs.

### 2. Real-World Validation Suite (`test_real_world.py`)
Evaluates the model against 50 diverse live URLs:
- **Benign Corpora:** High-traffic services (Google, YouTube, GitHub, Microsoft, Apple, Wikipedia, Amazon) across both HTTPS and HTTP schemes.
- **Adversarial / Phishing Corpora:** Credential harvesting forms (`secure-login-verify-account.xyz`), brand spoofing, IP-based login gateways, and nested deceptive subdomains.
- **Reporting Metrics:** Computes overall definitive accuracy, coverage rate, false positive rate, and flags border-zone samples for security team review.

---

## 💻 Web Application & Dashboard Architecture

The frontend and API service are built using **Flask** and **Bootstrap**:

- **Unified Threat Dashboard:** Single-input URL evaluation with animated threat-meter visualization.
- **Real-Time Diagnostics Card:** Breakdown of detected risks with plain-language explanations.
- **Actionable User Guidance:** Recommends concrete actions (e.g., verifying SSL certificates, avoiding credential entry, checking domain spelling).
- **Persistent Scan Telemetry:** Local SQLite database storing scan logs, threat distribution history, and daily threat trends.

---

## 📁 Directory Structure

```text
SafeNet-AI/
├── app/
│   ├── models/                 # Database schema & session handlers
│   ├── routes/                 # Flask route blueprints (API, UI, Telemetry)
│   ├── static/                 # Stylesheets (CSS), icons, and JS telemetry charts
│   └── templates/              # HTML5/Bootstrap Jinja2 templates
├── dataset/
│   └── PhiUSIIL_Phishing_URL_Dataset.csv   # Training dataset
├── model/
│   └── safenet_model_v2.pkl    # Serialized model artifact
├── tests/
│   ├── test_prediction_thresholds.py       # Threshold & invariant tests
│   └── test_real_world.py                  # Real-world benchmark suite
├── config.py                   # Central platform configuration
├── fast_feature_extractor.py   # Pure Python zero-latency feature engine
├── predict.py                  # Predictor class & probability banding
├── requirements.txt            # Project dependencies
├── run.py                      # Flask development server runner
├── train.py                    # Random Forest V2 training pipeline
└── README.md                   # Project documentation
```

---

## 🚀 Installation & Quickstart

### 1. Clone the Repository
```bash
git clone https://github.com/anshuman-pro/SafeNetAI.git
cd SafeNetAI
```

### 2. Set Up a Virtual Environment
```bash
# macOS/Linux
python3 -m venv .venv
source .venv/bin/activate

# Windows
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Train the Model (Optional if `.pkl` is present)
```bash
python train.py
```

### 5. Launch the Web Platform
```bash
python run.py
```
Open your browser and navigate to: `http://127.0.0.1:5000`

---

## 🔬 Running Tests & Benchmarks

Run unit tests and validation benchmarks using Python's test runner:

```bash
# Run prediction threshold and normalization invariant tests
python -m unittest ml/test_prediction_thresholds.py

# Run real-world validation against live benign and phishing URLs
python ml/test_real_world.py

# Accounts, per-user data, tokens and rate limits (SQLite, or PostgreSQL via DATABASE_URL)
python tests/test_multiuser.py

# The real model loads and scores URLs as expected
python tests/test_model_smoke.py
```

GitHub Actions runs the last two on every pull request and deploys `main`
to Vercel when they pass. See [docs/CI_CD.md](docs/CI_CD.md).

---

## 🧰 Technologies Used

- **Language:** Python 3.10+
- **Machine Learning:** `scikit-learn`, `NumPy`, `pandas`
- **Serialization & IO:** `joblib`
- **Web Backend:** `Flask`, `Jinja2`, `Werkzeug`
- **Storage:** `SQLite`
- **Frontend / UI:** `Bootstrap 5`, `HTML5`, `CSS3`, `JavaScript`
- **Testing:** `unittest`

---

## 🗺️ Roadmap

- [ ] **Transformer-Based Character Embeddings:** Experiment with 1D-CNN or character-level BiLSTM backbones for raw string sequence modeling.
- [ ] **Browser Extension:** Lightweight Chrome/Firefox extension communicating with the Flask REST endpoint for real-time browsing protection.
- [ ] **Automated Model Retraining:** Continuous integration pipeline retraining the model weekly against new verified phishing feeds (OpenPhish / PhishTank).
- [ ] **SHAP TreeExplainer:** Integrate SHAP waterfall plots into the UI for local feature attribution on flagged domains.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

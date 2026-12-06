# PhishGuard – AI-Based Phishing Website Detection and URL Security Analyzer

**PhishGuard** is a third-year engineering college project developed for the subject **Emerging Technologies (ETP)**. It is a full-stack cybersecurity web application built with **Python, Flask, Scikit-learn, SQLite, HTML5, CSS3, and JavaScript** that inspects website URLs statically to help users identify potentially suspicious or phishing links before interacting with them.

---

## 1. Problem Statement

Phishing attacks trick users into visiting deceptive websites that impersonate trusted banks, cloud services, or online stores in order to steal passwords, OTPs, and financial credentials. Many everyday users cannot easily tell a legitimate domain apart from a cleverly disguised phishing URL (such as lookalike hyphenated domains, deep subdomains, IP-based hostnames, URL shorteners, or `@` obfuscation).

## 2. Project Objectives

- Identify suspicious website URLs through static structural and lexical feature analysis.
- Combine machine learning classification (Random Forest) with a transparent, clearly labeled rule-based fallback when no trained dataset is present.
- Educate users about *why* a URL looks suspicious and provide actionable security recommendations.
- Track scan history and live threat statistics in a local SQLite database.
- Enforce strict security practices: **never visit submitted URLs**, never execute remote content, never claim a URL is 100% safe, and sanitize all inputs and database queries.

## 3. Key Features

- **Real-time URL Scanner (No Page Reload):** Submit a URL on the home page and view the classification (`Legitimate-looking`, `Suspicious`, `Potentially Phishing`), `0–100` risk score, risk level (`Low`, `Medium`, `High`), active detection mode, suspicious indicators, and recommendations.
- **12+ URL Security Checks:** Inspects URL length, domain length, dot count, hyphen count, IP address hostnames, `@` symbols, subdomain depth, URL shorteners, sensitive keywords, HTTPS usage, unusual characters/encoding, Punycode, and suspicious domain patterns.
- **Dual Detection Architecture:**
  - **Machine Learning Mode (`RandomForestClassifier`)** when a trained `.joblib` model exists in `models/`.
  - **Rule-based Fallback Mode** (clearly labeled in the UI and API) when no genuine labelled dataset has been trained yet.
- **Scan History & Dashboard (`/history`):** Search scanned URLs, filter by classification, sort by date, view live SQLite statistics and distribution bars, delete individual records, or clear all history with confirmation.
- **About Page (`/about`):** Explains the problem, solution, objectives, tech stack, and ethical security principles.

## 4. Technologies Used

| Layer | Technology |
| :--- | :--- |
| **Backend** | Python 3, Flask |
| **Machine Learning** | Scikit-learn (`RandomForestClassifier`), Pandas, NumPy, Joblib |
| **Database** | SQLite (`sqlite3` with parameterized queries) |
| **Frontend** | HTML5, CSS3 (custom responsive dark cybersecurity theme), Vanilla JavaScript |
| **Testing** | Pytest |

## 5. Project Architecture & Folder Structure

```text
PhishGuard/
├── app.py                      # Flask application factory, page routes, and REST API
├── config.py                   # Centralized paths and application settings
├── database.py                 # SQLite schema, parameterized CRUD queries, live stats
├── requirements.txt            # Python package dependencies
├── setup.bat                   # Windows setup script (venv + pip install + DB init)
├── run.bat                     # Windows launcher (activates venv, opens browser, runs Flask)
├── README.md                   # Complete project documentation
│
├── detector/
│   ├── __init__.py             # PhishingDetectionEngine orchestrator (ML or fallback)
│   ├── feature_extractor.py    # Static URL validation, normalization, 19-feature extractor
│   ├── rule_detector.py        # Transparent heuristic fallback engine & recommendations
│   ├── ml_detector.py          # Joblib Random Forest loader and inference wrapper
│   └── train_model.py          # CLI training pipeline for genuine labelled CSV datasets
│
├── models/
│   └── .gitkeep                # Place trained phishing_rf_model.joblib here
│
├── database/
│   └── .gitkeep                # SQLite database file (phishing_scans.db) stored here
│
├── templates/
│   ├── base.html               # Shared navigation bar, mode badge, and footer
│   ├── index.html              # Home page, scanner, result card, live stats, how it works
│   ├── history.html            # Dashboard analytics, distribution chart, searchable history
│   └── about.html              # Project overview, objectives, stack, security principles
│
├── static/
│   ├── css/style.css           # Responsive dark navy / purple-blue cybersecurity styling
│   ├── js/script.js            # Fetch API calls, dynamic DOM rendering, filters, modals
│   └── images/logo.svg         # PhishGuard shield vector logo
│
└── tests/
    ├── test_detector.py        # Feature extraction, rule fallback, and ML pipeline tests
    ├── test_database.py        # SQLite CRUD, search/filter/sort, stats, SQLi safety tests
    └── test_routes.py          # Flask page and REST API integration tests
```

## 6. Installation & Running on Windows

### Quick Start (Recommended)

1. Open the project folder in Windows Explorer or a terminal.
2. Double-click **`setup.bat`** (first time only) to create the `venv` virtual environment, install dependencies from `requirements.txt`, and initialize the SQLite database.
3. Double-click **`run.bat`** to start the Flask server and automatically open **`http://127.0.0.1:5000`** in your browser.

### Manual Command-Line Setup

```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python -c "from database import init_db; init_db()"
python app.py
```

Then visit `http://127.0.0.1:5000`.

## 7. How URL Detection Works

1. **Validation & Normalization:** Rejects empty inputs, whitespace/control characters, oversized URLs (`> 2048` chars), invalid domains, and non-HTTP(S) schemes such as `javascript:` or `file:`.
2. **Static Feature Extraction (`detector/feature_extractor.py`):** Extracts 19 numerical and structural features without making any network request to the target URL.
3. **Evaluation:**
   - **Rule-based Fallback (`detector/rule_detector.py`):** Computes a **Heuristic Risk Score (0–100)** from weighted structural indicators. It never treats HTTPS as proof of safety and never lets a single mild indicator alone label a URL as `Potentially Phishing`.
   - **Machine Learning (`detector/ml_detector.py`):** When a trained Random Forest model exists at `models/phishing_rf_model.joblib`, predicts phishing probability (`predict_proba`) and maps it to a `0–100` ML Risk Score.
4. **Classification Thresholds:**
   - `0 – 29`: **Legitimate-looking** (`Low` risk)
   - `30 – 59`: **Suspicious** (`Medium` risk)
   - `60 – 100`: **Potentially Phishing** (`High` risk)

## 8. Adding a Genuine Labelled Dataset & Training the Random Forest Model

PhishGuard ships without a bundled dataset and **does not fabricate synthetic training data**. By default, it runs in **Rule-based Fallback** mode.

To enable **Machine Learning (Random Forest)** mode using a genuine labelled phishing dataset (for example, from PhishTank, OpenPhish + Tranco/Majestic legitimate URLs, or a verified academic CSV dataset):

1. Prepare a CSV file (e.g., `data/phishing_urls.csv`) containing at least two columns:
   - A URL column (`url`, `URL`, `domain`, or pass `--url-col <name>`)
   - A label column (`label`, `status`, `result`, or pass `--label-col <name>`) where `1`/`phishing`/`bad` = phishing and `0`/`legitimate`/`benign`/`good` = legitimate.
2. Run the training pipeline from the project root:
   ```bat
   venv\Scripts\python.exe -m detector.train_model --dataset data\PhiUSIIL_Phishing_URL_Dataset.csv --url-col URL --label-col label --invert-labels --exclude-features url_length uses_https num_dots domain_dots num_hyphens num_subdomains domain_length unusual_char_count has_percent_encoding has_double_slash_in_path
   ```
   - Use `--invert-labels` when a source dataset uses `1 = legitimate` and `0 = phishing` (such as the UCI PhiUSIIL dataset).
   - Use `--exclude-features ...` for datasets where legitimate entries are stored exclusively as bare HTTPS root domains without paths, preventing the Random Forest from learning path-existence or HTTPS shortcuts as phishing signals.
3. This evaluates accuracy and ROC-AUC on a stratified, registrable-domain-disjoint holdout and saves:
   - `models/phishing_rf_model.joblib`
   - `models/model_metadata.json`
4. Restart `app.py` (or `run.bat`). PhishGuard will automatically detect the saved model and switch the active mode badge to **Machine Learning (Random Forest)**.

## 9. Database & API Overview

SQLite stores records in `database/phishing_scans.db` inside the `scan_history` table (`id`, `submitted_url`, `normalized_url`, `classification`, `risk_score`, `risk_level`, `detection_mode`, `suspicious_features`, `explanation`, `recommendations`, `scanned_at`).

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/` | `GET` | Home page with URL scanner and live statistics |
| `/history` | `GET` | Scan history table, details modal, and analytics dashboard |
| `/performance` | `GET` | Random Forest model performance metrics & confusion matrix |
| `/about` | `GET` | Project overview, objectives, and architecture |
| `/api/scan` | `POST` | Validate URL, run detection, save to SQLite, return JSON |
| `/api/history` | `GET` | List scans with `search`, `result`, and `sort` query params |
| `/api/history/<id>` | `GET` | Retrieve full scan details including extracted features |
| `/api/history/<id>` | `DELETE` | Delete a specific scan record |
| `/api/history` | `DELETE` | Clear all scan history records |
| `/api/report/<id>/pdf` | `GET` | Download a generated PDF security report for a scan |
| `/api/performance` | `GET` | Return held-out test metrics, confusion matrix, and importances |
| `/api/stats` | `GET` | Return live database statistics and recent activity |

The `/api/scan` response includes `model_debug` in Random Forest mode: the exact ordered feature columns and float32 input vector, model class probabilities, predicted class, and per-tree vote counts. The UI does not render this diagnostic payload.

## 10. Running Automated Tests

Run the Pytest suite from the project root:

```bat
venv\Scripts\python.exe -m pytest -v
```

## 11. Current Limitations & Future Enhancements

### Current Limitations
- **Static URL Inspection Only:** Does not inspect webpage HTML/DOM content, SSL/TLS certificate issuers, or WHOIS domain age (by design, to avoid visiting untrusted URLs or relying on external paid APIs).
- **No Pre-Bundled Dataset:** Operates in Rule-based Fallback mode until a genuine labelled phishing dataset is supplied to `train_model.py`.

### Future Enhancements
- Train and benchmark the Random Forest model on a large, regularly updated labelled dataset (e.g., PhishTank + Tranco).
- Add optional offline WHOIS/domain-reputation enrichment or browser extension integration.
- Export scan audit reports as CSV/PDF for security teams.
#   P h i s p i n g - w e b s i t e - d e t e c t i o n 
 
 
# PhishGuard — Project Overview

This document summarizes the PhishGuard project: what it is, what has been implemented, how components interact, and how to run and extend the system.

---

## Purpose

- **PhishGuard** is a local, lightweight phishing-detection system combining:
  - A fast-path local domain list (SQLite) for instant whitelist/blacklist checks.
  - A feature extractor that pulls lexical, WHOIS, SSL and HTML signals from pages.
  - A Random Forest classifier trained on synthetic data to score URLs.
  - A Flask backend exposing APIs and an Admin Dashboard.
  - A Chrome extension that intercepts navigation, queries the API, and injects a blocking overlay when phishing is detected.

---

## Repository Layout

```
phishing_detector/
├── backend/
│   ├── app.py                  # Flask API + Admin Dashboard server
│   ├── database.py             # SQLite helper, schema + seeding
│   ├── feature_extractor.py    # Lexical/WHOIS/SSL/HTML features
│   ├── classifier.py           # Model loader & predict wrapper (singleton)
│   ├── model_trainer.py        # Generates synthetic data, trains RandomForest
│   ├── model.pkl               # Serialized trained model (created by trainer)
│   ├── metrics.json            # Evaluation metrics saved after training
│   ├── templates/              # Admin dashboard HTML
│   │   └── dashboard.html
│   └── static/                 # Dashboard assets (CSS)
│       └── css/dashboard.css
├── extension/
│   ├── manifest.json           # Chrome manifest (MV3)
│   ├── background.js          # Intercepts navigation & calls backend
│   ├── content.js             # (Placeholder/static injection script)
│   ├── popup.html             # Extension popup UI
│   ├── popup.js               # Popup logic, reads scan state
│   └── popup.css
├── requirements.txt
├── README.md
└── OVERVIEW.md                 # (this file)
```

---

## What has been implemented (high level)

- Backend Flask server with endpoints and admin UI.
- Local SQLite fast-path domain list (whitelist/blacklist) with initial seeds.
- Feature extractor combining lexical, WHOIS, SSL and HTML signals.
- Random Forest model training pipeline with synthetic dataset generation and evaluation.
- Model persistence to `backend/model.pkl` and metrics saved to `backend/metrics.json`.
- Chrome extension (MV3) that intercepts navigation, calls the backend `/api/check-url`, stores per-tab state, and injects a blocking overlay when phishing is detected.
- Admin Dashboard to view logs, domain lists, metrics, and trigger retraining.

---

## Backend: responsibilities & endpoints

- File: `backend/app.py`
- Server binds to `127.0.0.1:5000` (development) and serves the Admin UI at `/admin`.

API endpoints (important ones):

- `POST /api/check-url` — Main inspection endpoint. Workflow:
  1. Normalize domain from supplied URL.
  2. Fast-path lookup in `tbl_domain_list` (whitelist/blacklist): immediate verdict (0% or 100% probability).
  3. If no fast-path hit: call `extract_features(url)` then `classifier.predict(features)` to return (class, probability).
  4. Log each check into `tbl_classification_log`.

- Admin endpoints (used by dashboard):
  - `GET /admin/api/logs` — Returns recent classification logs.
  - `GET /admin/api/domains` — Returns `whitelist` and `blacklist` domain arrays.
  - `POST /admin/api/domains` — Add/replace a domain rule (whitelist/blacklist).
  - `POST /admin/api/domains/delete` — Remove domain from local lists.
  - `GET /admin/api/metrics` — Returns `metrics.json` if present.
  - `POST /admin/api/retrain` — Triggers retraining via `model_trainer.train_model()` and reloads the classifier.

Database: `backend/phishing_detector.db` (path defined in `database.py`). Tables:

- `tbl_domain_list(domain, type)` — domain rules used for fast-path.
- `tbl_classification_log(url, verdict, probability, is_fast_path, created_at)` — history of checks.

Seeding: On first run `init_db()` seeds a few whitelisted and blacklisted domains (e.g., `google.com`, `github.com`, `testsafebrowsing.appspot.com`).

---

## Feature extraction & classifier

- File: `backend/feature_extractor.py`
- Extracted signals include (ordered feature vector):
  - url_length, dot_count, hyphen_count, has_ip, has_at, is_shortener,
    subdomain_count, slash_count, prefix_suffix, has_sensitive_words,
    domain_age_days, days_to_expiry, ssl_valid, is_popular,
    total_links, external_links_ratio, has_password_field, external_favicon,
    external_images_ratio, disables_right_click

- Sources used by extractor:
  - Lexical checks on the URL string (length, special chars, tokens).
  - WHOIS lookups (creation/expiry dates) when `python-whois` is available.
  - SSL/TLS handshake test for HTTPS hosts.
  - HTML parsing via `requests` and `beautifulsoup4` to count links, images, password fields, detect right-click prevention, external favicon/images.
  - Defaults / median imputation values are applied when live lookups fail.

- File: `backend/classifier.py`
  - `PhishingClassifier` singleton that loads `model.pkl` if present.
  - `predict(feature_dict)` returns `(class, phishing_probability)` where class 1 = phishing.
  - If `model.pkl` is missing the classifier attempts to auto-train by invoking `model_trainer.train_model()`.

- File: `backend/model_trainer.py`
  - Generates a synthetic dataset (1,500 samples by default) representing legitimate vs phishing distributions.
  - Trains a `RandomForestClassifier(n_estimators=100, max_depth=10)`.
  - Saves model to `backend/model.pkl` and metrics to `backend/metrics.json`.
  - `metrics.json` in this workspace currently contains very high metrics from the last run.

---

## Chrome extension

- Location: `extension/`
- `manifest.json` uses Manifest V3; requests `webNavigation`, `activeTab`, `storage`, and `scripting` and permits `http://127.0.0.1:5000/*`.
- `background.js` (service worker) listens to `chrome.webNavigation.onCommitted` for main-frame navigations, queries the backend `POST /api/check-url`, saves per-tab scan state to `chrome.storage.local`, and when the result is `phishing` injects a blocking overlay via `chrome.scripting.executeScript()`.
- The blocking overlay provides two actions: `Back to Safety` and `Proceed Anyway (Unsafe)` — the latter triggers a message to the background script which adds the domain to a local bypass list in `chrome.storage.local`.
- `popup.js` populates the popup UI from the per-tab state saved by the background worker and allows manually reporting/trusting/blocking domains (which call admin endpoints).

---

## Admin Dashboard

- Template: `backend/templates/dashboard.html` and style `backend/static/css/dashboard.css`.
- Provides tabs for Overview, Logs, Domain Lists, and Model Settings.
- Uses the admin API endpoints to display recent logs, domain lists, model metrics, and to trigger a retrain.

---

## Setup & Run (how to run locally)

1. Create a Python 3.8+ environment and install dependencies:

```bash
pip install -r requirements.txt
```

2. Start the backend server (initializes DB and seeds domains on first run):

```bash
python backend/app.py
```

3. Open the Admin Dashboard at:

http://127.0.0.1:5000/admin

4. Load the extension in Chrome (Developer mode → Load unpacked → select `extension/` folder).

Notes:
- The extension and backend communicate over the local network; ensure the backend is reachable at `http://127.0.0.1:5000`.
- If `python-whois` or network lookups fail, feature extraction will fall back to median defaults.

---

## Files of interest for edits

- Change endpoint behavior: `backend/app.py`
- Modify feature set or imputation: `backend/feature_extractor.py`
- Retrain or tune model: `backend/model_trainer.py` and re-run `python backend/model_trainer.py` or use the Admin `/admin/api/retrain` route.
- Dashboard markup/styles: `backend/templates/dashboard.html`, `backend/static/css/dashboard.css`
- Extension logic/UI: `extension/background.js`, `extension/popup.js`, `extension/popup.html`

---

## What you (we) have done so far — concise checklist

- Implemented a full Flask backend with API and admin UI.
- Built a feature extractor combining lexical/host/content signals with safe fallbacks.
- Implemented a Random Forest training pipeline and persistence layer for the model.
- Seeded a local domain fast-path DB and logging mechanisms.
- Built a Chrome extension that hooks navigation, queries the backend, and injects a blocking screen.
- Created a popup showing per-tab scan results and a dashboard to inspect logs and retrain the model.

---

If you want, I can:

- Commit this `OVERVIEW.md` to a git branch and create a short changelog.
- Run the backend here and perform a live smoke test (if you want me to start the server).
- Expand any section above with more implementation-level detail or diagrams.

Tell me which next step you prefer.

# Product Requirement Document (PRD)
## Project: Machine Learning-Based Phishing Detection System
### Version 2.0 — Standalone Web Application

---

## 1. Executive Summary & Objectives

The purpose of this product is to deliver a lightweight, real-time phishing detection system designed for individual online users and security analysts. The system accepts URLs submitted via a web interface, performs rapid checks against local domain lists, extracts lexical/host-based/content-based features, and utilises a supervised Machine Learning classifier to output a risk assessment.

**Core Objectives**

- **Zero-Hour Protection:** Move beyond purely reactive blacklists to detect newly deployed phishing domains via machine learning.
- **Accessible Interface:** Provide automated, non-technical risk ratings directly to users via a clean, public-facing web scanner page.
- **High Performance:** Return classification results within 2.0 seconds for the combined feature extraction and model inference pipeline.
- **Administrative Oversight:** A secured Flask dashboard for reviewing classification logs, managing domain lists, viewing model metrics, and triggering retraining.

---

## 2. System Architecture & Components

The system is a **centralised standalone web application** running on a Python/Flask backend. The browser extension architecture has been removed.

```
[ User Browser ]
       │  GET /              → Public Scanner Page (index.html)
       │  POST /api/scan     → URL Classification API
       │  GET /admin         → Secured Admin Dashboard (requires login)
       ▼
[ Flask Application Layer ]  ◄──────────► [ SQLite Database ]
       │                                    tbl_domain_list
       │                                    tbl_classification_log
       ▼                                    tbl_admin
[ Feature Extraction Module ]
  Lexical · WHOIS · SSL · HTML (BeautifulSoup, static parse only)
       │
       ▼
[ Machine Learning Pipeline ]
  Random Forest Classifier (scikit-learn)
```

**Technology Stack:**
| Component | Technology |
|-----------|------------|
| Backend   | Python 3, Flask |
| ML        | scikit-learn, NumPy, pandas |
| Database  | SQLite (via Python `sqlite3`) |
| Frontend  | Jinja2 server-rendered HTML, Vanilla CSS, Vanilla JS |
| Auth      | Flask sessions + werkzeug password hashing (bcrypt-style) |
| HTML Parsing | BeautifulSoup4 with lxml parser |

---

## 3. Detailed Functional Requirements

### 3.1 Route Configuration

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/` | Public landing page — URL scanner interface |
| POST | `/api/scan` | Unified classification endpoint (JSON in/out) |
| GET | `/admin` | Admin dashboard — requires session login |
| GET | `/admin/login` | Login page |
| POST | `/admin/login` | Login form handler |
| GET | `/admin/logout` | Session teardown |
| GET | `/admin/api/logs` | Fetch classification log (auth required) |
| GET | `/admin/api/domains` | Fetch domain whitelist/blacklist (auth required) |
| POST | `/admin/api/domains` | Add domain rule (auth required) |
| POST | `/admin/api/domains/delete` | Remove domain rule (auth required) |
| GET | `/admin/api/metrics` | Fetch model performance metrics (auth required) |
| POST | `/admin/api/retrain` | Trigger Random Forest retraining (auth required) |

### 3.2 Input & Pre-Processing (API Layer — `/api/scan`)

- Accepts a raw URL string via a `POST` request with JSON body `{"url": "..."}`.
- Normalises the URL scheme (`http://` prefix added if missing).
- **Fast-Path Filter:** Instantly matches the URL domain against `tbl_domain_list`. If matched, returns verdict without ML inference.
- All scan results are persisted to `tbl_classification_log`.

**API Response Schema:**
```json
{
  "url":         "https://example.com",
  "domain":      "example.com",
  "verdict":     "legitimate | phishing",
  "confidence":  0.92,
  "is_fast_path": false,
  "message":     "Classified by Random Forest (phishing probability: 8.0%)."
}
```

### 3.3 Feature Extraction Engine

If the URL passes the fast-path filter, the system extracts a vector of 20 features:

| Category | Features |
|----------|----------|
| **Lexical (URL-based)** | URL length, dot count, hyphen count, IP address presence, `@` token presence, URL shortener match, subdomain count, slash count, hyphen-in-domain flag, sensitive keyword presence |
| **Host-based (Domain)** | Domain age (days), days to expiry, SSL/TLS validity, domain popularity rank |
| **Content-based (HTML)** | Total hyperlinks, external links ratio, password field presence, external favicon, external images ratio, right-click disable detection |

- **Data Imputation:** Missing values (e.g., WHOIS timeout) are automatically substituted with median training values.
- **Safe Parsing:** HTML content is parsed as a static tree via BeautifulSoup/lxml. No JavaScript execution occurs.

### 3.4 Classification Engine

- **Algorithm:** Random Forest Classifier (scikit-learn).
- **Output:** Binary classification (0 = Legitimate, 1 = Phishing Suspected) plus a calibrated probability score (confidence percentage).
- **Fallback:** If the model file is missing, it is auto-trained on a synthetic dataset; inference falls back to 0.5 confidence.

### 3.5 Frontend Interface

**Public Scanner Page (`/`)**
- Hero section with tagline and animated visual.
- Central URL input field with "Scan URL" submit button.
- Client-side JavaScript intercepts form submission and calls `POST /api/scan` via `fetch()`.
- DOM updates dynamically — verdict badge, animated confidence ring, detection method tag — without page reload.
- 15-second client-side timeout with user-friendly error message.
- Live statistics bar showing total scans, threats blocked, and safe URLs confirmed.

**Admin Dashboard (`/admin`)**
- Session-authenticated (redirects to `/admin/login` if not logged in).
- Four tabs: Overview (stats), Scan Logs (searchable table), Domain Lists (add/delete rules), Classifier Settings (metrics + retrain).
- Logout button and back-to-scanner link in sidebar.
- Username displayed in sidebar footer.

**Admin Login (`/admin/login`)**
- Username/password form submitted via POST.
- Credentials verified against `tbl_admin` using `werkzeug.security.check_password_hash`.
- Flask `flash()` used to render error messages on invalid login.
- Password visibility toggle.

### 3.6 Database Schema

```sql
-- Trusted/malicious domain list for fast-path filter
CREATE TABLE tbl_domain_list (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain      TEXT UNIQUE NOT NULL,
    type        TEXT NOT NULL,   -- 'whitelist' or 'blacklist'
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- All scan results
CREATE TABLE tbl_classification_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT NOT NULL,
    verdict     TEXT NOT NULL,   -- 'legitimate' or 'phishing'
    probability REAL NOT NULL,
    is_fast_path INTEGER NOT NULL, -- 1 = fast path, 0 = ML
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Admin user accounts
CREATE TABLE tbl_admin (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

Default seed: `username=admin`, `password=phishguard2025` (bcrypt hash stored).

---

## 4. Non-Functional Requirements

| Requirement | Specification |
|------------|---------------|
| **Latency** | Feature extraction + ML inference ≤ 2.0 seconds |
| **Accuracy** | Minimum 90% on balanced evaluation sets |
| **Security** | Admin routes protected by session token; passwords stored as Werkzeug bcrypt hashes |
| **Fail-Safe** | HTML parsed as static data tree — no JS evaluation on backend |
| **Timeout Handling** | Network requests (WHOIS, SSL, HTML fetch) use 2–3s timeouts; missing data is imputed |
| **CORS** | Enabled only for `/api/*` routes (public scanner) |

---

## 5. File Structure

```
phishing detector/
├── requirements.txt
├── prd.md
└── backend/
    ├── app.py                    ← Flask application + all routes
    ├── database.py               ← SQLite init, schema, seed
    ├── feature_extractor.py      ← 20-feature extraction engine
    ├── classifier.py             ← Random Forest singleton
    ├── model_trainer.py          ← Training pipeline
    ├── model.pkl                 ← Serialised model weights
    ├── metrics.json              ← Last training metrics
    ├── phishing_detector.db      ← SQLite database file
    ├── templates/
    │   ├── index.html            ← Public scanner page
    │   ├── admin_login.html      ← Admin login page
    │   └── dashboard.html        ← Admin dashboard
    └── static/
        └── css/
            ├── index.css         ← Public page styles
            └── dashboard.css     ← Dashboard styles
```
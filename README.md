# PhishGuard: Machine Learning-Based Phishing Detection System

PhishGuard is a lightweight, real-time phishing detection system designed for individual online safety. It combines a local fast-path database (SQLite) with a supervised Machine Learning classifier (Random Forest) and intercepts browser traffic via a Chrome extension client.

---

## 📂 Project Structure

```text
phishing_detector/
│
├── backend/
│   ├── app.py                  # Main Flask API and Admin Dashboard server
│   ├── database.py             # SQLite helper (initializes schemas & seeds domains)
│   ├── feature_extractor.py    # Extracts lexical, SSL, WHOIS, and HTML features
│   ├── classifier.py           # Loads model weights and processes classification checks
│   ├── model_trainer.py        # Generates training data and fits the Random Forest model
│   ├── model.pkl               # Serialized classifier weights (trained model)
│   ├── metrics.json            # Model performance results (accuracy, precision, etc.)
│   ├── templates/
│   │   └── dashboard.html      # Glassmorphic Admin HTML layout
│   └── static/
│       └── css/
│           └── dashboard.css   # Admin Dashboard styling stylesheet
│
├── extension/
│   ├── manifest.json           # Chrome extension configuration (Manifest V3)
│   ├── background.js           # Intercepts navigation events and performs API lookups
│   ├── content.js              # Inline placeholder script
│   ├── popup.html              # Extension action popup interface
│   ├── popup.js                # Renders active tab safety risk gauge
│   └── popup.css               # Extension panel styling stylesheet
│
├── requirements.txt            # Python dependencies list
└── README.md                   # This instruction and deployment file
```

---

## 🚀 Setup & Execution Guide

To run this project on another machine, follow these steps:

### Prerequisites
*   **Python 3.8+** must be installed.
*   **Google Chrome** (or any Chromium-based browser like Brave or Edge) to load the extension.

### Step 1: Install Python Dependencies
Open your command terminal, navigate to this project folder, and run:

```bash

pip install -r requirements.txt

```
This installs the required libraries: `Flask`, `Flask-CORS`, `scikit-learn`, `beautifulsoup4`, `requests`, `python-whois`, `numpy`, and `pandas`.

### Step 2: Start the Backend Server
Run the Flask server script:
```bash

python backend/app.py

```
On the first startup, this will automatically:
1. Initialize the SQLite database (`backend/phishing_detector.db`).
2. Seed default whitelist and blacklist domains.
3. Start the local server at `http://127.0.0.1:5000`.

*Keep this terminal window running in the background.*

### Step 3: Open the Admin Dashboard
Open a browser and navigate to:
```url
http://127.0.0.1:5000/admin
```
This is your admin command center where you can view live scan logs, metrics, manually edit domain rules, or trigger model retraining.

### Step 4: Load the Chrome Browser Extension
1. Open Google Chrome and type `chrome://extensions/` in the address bar.
2. Toggle on **Developer mode** (top-right corner).
3. Click the **Load unpacked** button (top-left corner).
4. Navigate to this project directory and select the **`extension/`** folder.
5. The **PhishGuard ML Detector** icon should now be visible in your extensions toolbar.

---

## 🧪 How to Verify and Test

To confirm everything works correctly, test the extension on these URLs:

1.  **Fast-Path Whitelist Test**: Navigate to `https://google.com` or `https://github.com`. Click the extension icon. It will instantly show **0% Risk (Legitimate)**, fetched in <5ms from the local whitelist.
2.  **Fast-Path Blacklist Test**: Navigate to `http://testsafebrowsing.appspot.com` (harmless Safe Browsing test page) or `http://secure-update-account.com`. The extension will immediately intercept the navigation, block the page with a warning overlay, and show **100% Risk**.
3.  **Machine Learning Test**: Navigate to any other standard page. The extension will perform dynamic feature extraction and run the Random Forest model to calculate the risk score based on lexical indicators, WHOIS registry age, and active page source elements.
4.  **Check Logs**: Refresh the Admin Dashboard page (`http://127.0.0.1:5000/admin`) to verify that the scans and verdicts were logged.

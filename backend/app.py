import os
import sys
import json
import urllib.parse
from functools import wraps
from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash
from flask_cors import CORS
from werkzeug.security import check_password_hash

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import init_db, get_db_connection
from feature_extractor import extract_features
from classifier import classifier
from model_trainer import train_model

app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = os.environ.get('PHISHGUARD_SECRET', 'phishguard-secret-key-change-in-prod-2025')

# CORS only needed for /api/* (public scanner endpoint)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Ensure database is initialized on startup
init_db()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_domain(url):
    if not (url.startswith('http://') or url.startswith('https://')):
        parsed = urllib.parse.urlparse('http://' + url)
    else:
        parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc or parsed.path
    if ':' in domain:
        domain = domain.split(':')[0]
    return domain.lower()


def login_required(f):
    """Decorator — redirects to /admin/login if the session is not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    return render_template('index.html')


# ---------------------------------------------------------------------------
# Admin Auth Routes
# ---------------------------------------------------------------------------

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if session.get('admin_logged_in'):
        return redirect(url_for('admin'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT password_hash FROM tbl_admin WHERE username = ?', (username,))
        row = cursor.fetchone()
        conn.close()

        if row and check_password_hash(row['password_hash'], password):
            session['admin_logged_in'] = True
            session['admin_username'] = username
            return redirect(url_for('admin'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template('admin_login.html')


@app.route('/admin/logout')
def admin_logout():
    session.clear()
    return redirect(url_for('admin_login'))


@app.route('/admin')
@login_required
def admin():
    return render_template('dashboard.html', username=session.get('admin_username', 'Admin'))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """
    Unified scan endpoint.
    Accepts: {"url": "<string>"}
    Returns: {"url", "domain", "verdict", "confidence", "is_fast_path", "message"}
    """
    data = request.get_json() or {}
    url = data.get('url', '').strip()

    if not url:
        return jsonify({"error": "URL parameter is required"}), 400

    # Basic URL normalisation
    if not (url.startswith('http://') or url.startswith('https://')):
        url = 'http://' + url

    domain = get_domain(url)

    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Fast-path lookup
    cursor.execute('SELECT type FROM tbl_domain_list WHERE domain = ?', (domain,))
    row = cursor.fetchone()

    if row:
        domain_type = row['type']
        verdict = 'legitimate' if domain_type == 'whitelist' else 'phishing'
        confidence = 0.02 if domain_type == 'whitelist' else 0.98
        is_fast_path = 1

        cursor.execute(
            'INSERT INTO tbl_classification_log (url, verdict, probability, is_fast_path) VALUES (?, ?, ?, ?)',
            (url, verdict, confidence, is_fast_path)
        )
        conn.commit()
        conn.close()

        return jsonify({
            "url": url,
            "domain": domain,
            "verdict": verdict,
            "confidence": confidence,
            "is_fast_path": True,
            "message": f"Domain matched in local {domain_type}."
        })

    # 2. ML inference path
    try:
        features, diagnostics = extract_features(url)
        pred_class, phish_prob = classifier.predict(features)
        verdict = 'phishing' if pred_class == 1 else 'legitimate'
        confidence = phish_prob if pred_class == 1 else (1.0 - phish_prob)

        cursor.execute(
            'INSERT INTO tbl_classification_log (url, verdict, probability, is_fast_path) VALUES (?, ?, ?, ?)',
            (url, verdict, phish_prob, 0)
        )
        conn.commit()
        conn.close()

        return jsonify({
            "url": url,
            "domain": domain,
            "verdict": verdict,
            "confidence": confidence,
            "is_fast_path": False,
            "message": f"Classified by Random Forest (phishing probability: {phish_prob:.1%}).",
            "diagnostics": diagnostics
        })

    except Exception as e:
        if conn:
            conn.close()
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500


# ---------------------------------------------------------------------------
# Admin API Routes (session-protected)
# ---------------------------------------------------------------------------

@app.route('/admin/api/logs', methods=['GET'])
@login_required
def get_logs():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM tbl_classification_log ORDER BY created_at DESC LIMIT 100')
    rows = cursor.fetchall()
    conn.close()

    logs = [{
        "id": r['id'],
        "url": r['url'],
        "verdict": r['verdict'],
        "probability": r['probability'],
        "is_fast_path": bool(r['is_fast_path']),
        "created_at": r['created_at']
    } for r in rows]
    return jsonify(logs)


@app.route('/admin/api/domains', methods=['GET'])
@login_required
def get_domains():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT domain, type FROM tbl_domain_list ORDER BY domain ASC')
    rows = cursor.fetchall()
    conn.close()

    whitelist, blacklist = [], []
    for r in rows:
        (whitelist if r['type'] == 'whitelist' else blacklist).append(r['domain'])

    return jsonify({"whitelist": whitelist, "blacklist": blacklist})


@app.route('/admin/api/domains', methods=['POST'])
@login_required
def add_domain():
    data = request.get_json() or {}
    domain = data.get('domain', '').strip().lower()
    domain_type = data.get('type', '').strip().lower()

    if not domain or domain_type not in ('whitelist', 'blacklist'):
        return jsonify({"error": "Invalid domain or type. Must be 'whitelist' or 'blacklist'"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT OR REPLACE INTO tbl_domain_list (domain, type) VALUES (?, ?)',
            (domain, domain_type)
        )
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": f"Domain {domain} added to {domain_type}"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/admin/api/domains/delete', methods=['POST'])
@login_required
def delete_domain():
    data = request.get_json() or {}
    domain = data.get('domain', '').strip().lower()

    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM tbl_domain_list WHERE domain = ?', (domain,))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": f"Domain {domain} removed from local lists"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/admin/api/metrics', methods=['GET'])
@login_required
def get_metrics():
    metrics_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'metrics.json')
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            metrics = json.load(f)
        return jsonify(metrics)
    else:
        return jsonify({"error": "No metrics available. Please trigger retraining."}), 404


@app.route('/admin/api/retrain', methods=['POST'])
@login_required
def retrain():
    try:
        metrics = train_model()
        classifier.load_model()
        return jsonify({"success": True, "message": "Model retrained successfully", "metrics": metrics})
    except Exception as e:
        return jsonify({"error": f"Retraining failed: {str(e)}"}), 500


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)

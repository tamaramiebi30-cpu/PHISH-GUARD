import os
import sys
import urllib.parse
import json
from flask import Flask, request, jsonify, render_template, send_from_directory
from flask_cors import CORS

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import init_db, get_db_connection
from feature_extractor import extract_features
from classifier import classifier
from model_trainer import train_model

app = Flask(__name__, template_folder='templates', static_folder='static')
# Enable CORS for Chrome Extension requests
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Ensure database is initialized on startup
init_db()

def get_domain(url):
    if not (url.startswith('http://') or url.startswith('https://')):
        parsed = urllib.parse.urlparse('http://' + url)
    else:
        parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc or parsed.path
    if ':' in domain:
        domain = domain.split(':')[0]
    return domain.lower()

@app.route('/')
def index():
    return jsonify({"status": "running", "service": "Phishing Detector API"})

@app.route('/admin')
def admin():
    return render_template('dashboard.html')

@app.route('/api/check-url', methods=['POST'])
def check_url():
    data = request.get_json() or {}
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({"error": "URL parameter is required"}), 400
        
    domain = get_domain(url)
    
    # 1. Fast-path lookup
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT type FROM tbl_domain_list WHERE domain = ?', (domain,))
    row = cursor.fetchone()
    
    if row:
        domain_type = row['type']
        verdict = 'legitimate' if domain_type == 'whitelist' else 'phishing'
        probability = 0.0 if domain_type == 'whitelist' else 1.0
        is_fast_path = 1
        
        # Log the check
        cursor.execute('''
            INSERT INTO tbl_classification_log (url, verdict, probability, is_fast_path)
            VALUES (?, ?, ?, ?)
        ''', (url, verdict, probability, is_fast_path))
        conn.commit()
        conn.close()
        
        return jsonify({
            "url": url,
            "domain": domain,
            "verdict": verdict,
            "probability": probability,
            "is_fast_path": True,
            "message": f"Domain matched in local list ({domain_type})"
        })
        
    # 2. Extract features & Classify
    try:
        features, diagnostics = extract_features(url)
        pred_class, probability = classifier.predict(features)
        verdict = 'phishing' if pred_class == 1 else 'legitimate'
        is_fast_path = 0
        
        # Log the check
        cursor.execute('''
            INSERT INTO tbl_classification_log (url, verdict, probability, is_fast_path)
            VALUES (?, ?, ?, ?)
        ''', (url, verdict, probability, is_fast_path))
        conn.commit()
        conn.close()
        
        return jsonify({
            "url": url,
            "domain": domain,
            "verdict": verdict,
            "probability": probability,
            "is_fast_path": False,
            "features_extracted": len(features),
            "diagnostics": diagnostics
        })
    except Exception as e:
        if conn:
            conn.close()
        return jsonify({"error": f"Feature extraction or classification failed: {str(e)}"}), 500

# --- Admin API Routes ---

@app.route('/admin/api/logs', methods=['GET'])
def get_logs():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM tbl_classification_log ORDER BY created_at DESC LIMIT 100')
    rows = cursor.fetchall()
    conn.close()
    
    logs = []
    for r in rows:
        logs.append({
            "id": r['id'],
            "url": r['url'],
            "verdict": r['verdict'],
            "probability": r['probability'],
            "is_fast_path": bool(r['is_fast_path']),
            "created_at": r['created_at']
        })
    return jsonify(logs)

@app.route('/admin/api/domains', methods=['GET'])
def get_domains():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT domain, type FROM tbl_domain_list ORDER BY domain ASC')
    rows = cursor.fetchall()
    conn.close()
    
    whitelist = []
    blacklist = []
    for r in rows:
        if r['type'] == 'whitelist':
            whitelist.append(r['domain'])
        else:
            blacklist.append(r['domain'])
            
    return jsonify({
        "whitelist": whitelist,
        "blacklist": blacklist
    })

@app.route('/admin/api/domains', methods=['POST'])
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
def get_metrics():
    metrics_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'metrics.json')
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            metrics = json.load(f)
        return jsonify(metrics)
    else:
        return jsonify({"error": "No metrics available. Please trigger retraining."}), 404

@app.route('/admin/api/retrain', methods=['POST'])
def retrain():
    try:
        # Trigger retraining
        metrics = train_model()
        # Force re-loading of the model in the classifier singleton
        classifier.load_model()
        return jsonify({"success": True, "message": "Model retrained successfully", "metrics": metrics})
    except Exception as e:
        return jsonify({"error": f"Retraining failed: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)

import os
import pickle
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from datetime import datetime
# Feature names in order
from feature_extractor import FEATURE_NAMES

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'model.pkl')
METRICS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'metrics.json')

def generate_synthetic_data(num_samples=1500):
    """
    Generates a realistic synthetic training dataset for phishing detection.
    This ensures training is reproducible, offline-ready, and aligns with standard distributions.
    """
    np.random.seed(42)
    half = num_samples // 2
    
    # 0 = Legitimate, 1 = Phishing
    
    # --- Legitimate Data Generation ---
    legit_data = {
        'url_length': np.random.normal(38.0, 12.0, half).clip(10, 200),
        'dot_count': np.random.poisson(1.8, half).clip(1, 8),
        'hyphen_count': np.random.poisson(0.2, half).clip(0, 5),
        'has_ip': np.random.choice([0, 1], half, p=[0.995, 0.005]),
        'has_at': np.random.choice([0, 1], half, p=[0.998, 0.002]),
        'is_shortener': np.random.choice([0, 1], half, p=[0.99, 0.01]),
        'subdomain_count': np.random.poisson(0.6, half).clip(0, 4),
        'slash_count': np.random.poisson(2.5, half).clip(1, 8),
        'prefix_suffix': np.random.choice([0, 1], half, p=[0.92, 0.08]),
        'has_sensitive_words': np.random.choice([0, 1], half, p=[0.96, 0.04]),
        'domain_age_days': np.random.normal(2100.0, 600.0, half).clip(180, 7300), # 6 months to 20 years
        'days_to_expiry': np.random.normal(320.0, 150.0, half).clip(10, 730),
        'ssl_valid': np.random.choice([0, 1], half, p=[0.05, 0.95]), # 95% SSL valid
        'is_popular': np.random.choice([0, 1], half, p=[0.75, 0.25]), # 25% popular
        'total_links': np.random.normal(45.0, 25.0, half).clip(0, 300),
        'external_links_ratio': np.random.normal(0.12, 0.08, half).clip(0.0, 1.0),
        'has_password_field': np.random.choice([0, 1], half, p=[0.92, 0.08]),
        'external_favicon': np.random.choice([0, 1], half, p=[0.93, 0.07]),
        'external_images_ratio': np.random.normal(0.15, 0.1, half).clip(0.0, 1.0),
        'disables_right_click': np.random.choice([0, 1], half, p=[0.99, 0.01])
    }
    
    df_legit = pd.DataFrame(legit_data)
    df_legit['label'] = 0
    
    # --- Phishing Data Generation ---
    phish_data = {
        'url_length': np.random.normal(82.0, 25.0, half).clip(15, 300),
        'dot_count': np.random.poisson(3.8, half).clip(1, 12),
        'hyphen_count': np.random.poisson(1.8, half).clip(0, 10),
        'has_ip': np.random.choice([0, 1], half, p=[0.92, 0.08]),
        'has_at': np.random.choice([0, 1], half, p=[0.94, 0.06]),
        'is_shortener': np.random.choice([0, 1], half, p=[0.82, 0.18]),
        'subdomain_count': np.random.poisson(2.1, half).clip(0, 8),
        'slash_count': np.random.poisson(4.8, half).clip(1, 12),
        'prefix_suffix': np.random.choice([0, 1], half, p=[0.60, 0.40]), # 40% have hyphen in domain
        'has_sensitive_words': np.random.choice([0, 1], half, p=[0.38, 0.62]), # 62% have phishing keywords
        'domain_age_days': np.random.normal(72.0, 50.0, half).clip(5, 365), # mostly under 1 year old
        'days_to_expiry': np.random.normal(95.0, 60.0, half).clip(1, 365),
        'ssl_valid': np.random.choice([0, 1], half, p=[0.75, 0.25]), # 75% have invalid SSL
        'is_popular': np.zeros(half), # Phishing sites are never popular domains
        'total_links': np.random.normal(8.0, 6.0, half).clip(0, 60), # Phishing sites have few links
        'external_links_ratio': np.random.normal(0.72, 0.18, half).clip(0.0, 1.0), # many external links
        'has_password_field': np.random.choice([0, 1], half, p=[0.45, 0.55]), # 55% have passwords inputs
        'external_favicon': np.random.choice([0, 1], half, p=[0.40, 0.60]),
        'external_images_ratio': np.random.normal(0.68, 0.2, half).clip(0.0, 1.0),
        'disables_right_click': np.random.choice([0, 1], half, p=[0.78, 0.22])
    }
    
    df_phish = pd.DataFrame(phish_data)
    df_phish['label'] = 1
    
    # Combine and shuffle
    df = pd.concat([df_legit, df_phish], ignore_index=True)
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    
    return df

def train_model():
    print("Generating training dataset...")
    df = generate_synthetic_data()
    
    X = df[FEATURE_NAMES]
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("Training Random Forest Classifier...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)
    
    # Evaluation
    y_pred = clf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    metrics = {
        'accuracy': float(accuracy),
        'precision': float(precision),
        'recall': float(recall),
        'f1_score': float(f1),
        'trained_at': datetime.now().isoformat(),
        'samples': len(df)
    }
    
    print("\nModel Evaluation Metrics:")
    print(f"  Accuracy:  {accuracy:.4f}")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1 Score:  {f1:.4f}")
    
    # Save the model
    with open(MODEL_PATH, 'wb') as f:
        pickle.dump(clf, f)
    print(f"Model saved to: {MODEL_PATH}")
    
    # Save the metrics
    with open(METRICS_PATH, 'w') as f:
        json.dump(metrics, f, indent=2)
    print(f"Metrics saved to: {METRICS_PATH}")
    
    return metrics

if __name__ == '__main__':
    train_model()

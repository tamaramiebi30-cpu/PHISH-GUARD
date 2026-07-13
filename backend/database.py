import os
import sqlite3
from werkzeug.security import generate_password_hash

DATABASE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'phishing_detector.db')

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    # Ensure backend directory exists
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create domain list table (fast-path filter)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tbl_domain_list (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            type TEXT NOT NULL, -- 'whitelist' or 'blacklist'
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create classification logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tbl_classification_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            verdict TEXT NOT NULL, -- 'legitimate' or 'phishing'
            probability REAL NOT NULL,
            is_fast_path INTEGER NOT NULL, -- 1 for True, 0 for False
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create admin users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tbl_admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    conn.commit()
    
    # Seed default admin account (username: admin, password: phishguard2025)
    try:
        cursor.execute(
            'INSERT OR IGNORE INTO tbl_admin (username, password_hash) VALUES (?, ?)',
            ('admin', generate_password_hash('phishguard2025'))
        )
    except Exception:
        pass

    conn.commit()

    # Seed default domains
    default_domains = [
        # Whitelisted
        ('calebuniversity.edu.ng', 'whitelist'),
        ('github.com', 'whitelist'),
        ('google.com', 'whitelist'),
        ('microsoft.com', 'whitelist'),
        # Blacklisted
        ('testsafebrowsing.appspot.com', 'blacklist'),
        ('secure-update-account.com', 'blacklist'),
        ('login-verify-bank.net', 'blacklist')
    ]
    
    for domain, domain_type in default_domains:
        try:
            cursor.execute(
                'INSERT INTO tbl_domain_list (domain, type) VALUES (?, ?)',
                (domain, domain_type)
            )
        except sqlite3.IntegrityError:
            # Already seeded
            pass
            
    conn.commit()
    conn.close()
    print(f"Database initialized and seeded at: {DATABASE_PATH}")

if __name__ == '__main__':
    init_db()

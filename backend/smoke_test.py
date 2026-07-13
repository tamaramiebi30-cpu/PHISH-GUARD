import requests

base = 'http://127.0.0.1:5000'

# Test 1: Landing page
r = requests.get(base + '/')
print(f"GET /  -> {r.status_code} ({'OK' if r.status_code == 200 else 'FAIL'})")

# Test 2: Whitelist fast-path
r = requests.post(base + '/api/scan', json={'url': 'https://google.com'}, timeout=10)
d = r.json()
verdict = d.get('verdict')
conf = d.get('confidence', 0) * 100
fp = d.get('is_fast_path')
print(f"POST /api/scan google.com  -> {verdict} ({conf:.0f}% conf, fast_path={fp})")

# Test 3: Blacklist fast-path
r = requests.post(base + '/api/scan', json={'url': 'http://login-verify-bank.net'}, timeout=10)
d = r.json()
verdict = d.get('verdict')
conf = d.get('confidence', 0) * 100
fp = d.get('is_fast_path')
print(f"POST /api/scan blacklist   -> {verdict} ({conf:.0f}% conf, fast_path={fp})")

# Test 4: Admin redirect (no session)
r = requests.get(base + '/admin', allow_redirects=False)
status_ok = r.status_code == 302
print(f"GET /admin (no session)   -> {r.status_code} ({'REDIRECT OK' if status_ok else 'FAIL'})")

# Test 5: Login page accessible
r = requests.get(base + '/admin/login')
print(f"GET /admin/login           -> {r.status_code} ({'OK' if r.status_code == 200 else 'FAIL'})")

# Test 6: Missing URL param
r = requests.post(base + '/api/scan', json={}, timeout=5)
print(f"POST /api/scan (no url)   -> {r.status_code} (expect 400) {'OK' if r.status_code == 400 else 'FAIL'}")

print("--- All smoke tests complete ---")

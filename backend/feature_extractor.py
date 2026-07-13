import re
import socket
import ssl
import urllib.parse
from datetime import datetime
import bs4
import requests

# We import whois inside a try-except to allow running even if not installed
try:
    import whois
except ImportError:
    whois = None

# Known URL shorteners
SHORTENER_DOMAINS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'rebrand.ly', 'is.gd', 'tiny.cc', 
    'ow.ly', 'buff.ly', 'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr'
}

# Popular domains to mock traffic rank/popularity feature
POPULAR_DOMAINS = {
    'google.com', 'youtube.com', 'facebook.com', 'microsoft.com', 'apple.com',
    'amazon.com', 'netflix.com', 'github.com', 'wikipedia.org', 'twitter.com',
    'instagram.com', 'linkedin.com', 'yahoo.com', 'zoom.us', 'live.com'
}

# Sensitive keywords in phishing URLs
SENSITIVE_WORDS = {'login', 'secure', 'bank', 'update', 'signin', 'account', 'verify', 'webscr', 'cmd'}

# Feature names in the exact order they are fed to the model
FEATURE_NAMES = [
    'url_length',
    'dot_count',
    'hyphen_count',
    'has_ip',
    'has_at',
    'is_shortener',
    'subdomain_count',
    'slash_count',
    'prefix_suffix',
    'has_sensitive_words',
    'domain_age_days',
    'days_to_expiry',
    'ssl_valid',
    'is_popular',
    'total_links',
    'external_links_ratio',
    'has_password_field',
    'external_favicon',
    'external_images_ratio',
    'disables_right_click'
]

# Default median values for imputation if lookups/fetches fail
MEDIAN_VALUES = {
    'url_length': 45.0,
    'dot_count': 2.0,
    'hyphen_count': 0.0,
    'has_ip': 0.0,
    'has_at': 0.0,
    'is_shortener': 0.0,
    'subdomain_count': 1.0,
    'slash_count': 3.0,
    'prefix_suffix': 0.0,
    'has_sensitive_words': 0.0,
    'domain_age_days': 365.0 * 3, # 3 years
    'days_to_expiry': 365.0 / 2,  # 6 months
    'ssl_valid': 1.0,
    'is_popular': 0.0,
    'total_links': 15.0,
    'external_links_ratio': 0.1,
    'has_password_field': 0.0,
    'external_favicon': 0.0,
    'external_images_ratio': 0.1,
    'disables_right_click': 0.0
}

def parse_date(d):
    if not d:
        return None
    if isinstance(d, list):
        # Some registrar queries return list of dates, pick first
        d = d[0]
    if isinstance(d, datetime):
        return d
    if isinstance(d, str):
        # Clean string from WHOIS response
        clean_d = d.strip().split()[0]
        for fmt in ('%Y-%m-%d', '%d-%m-%Y', '%Y/%m/%d', '%d/%m/%Y', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S'):
            try:
                return datetime.strptime(clean_d, fmt)
            except ValueError:
                continue
    return None

def extract_features(url):
    """
    Extracts a feature dictionary from a URL.
    Returns:
        dict: A dictionary mapping feature name to value (numeric).
        dict: A dictionary of diagnostic details (errors, raw WHOIS strings, etc.)
    """
    features = {}
    diagnostics = {}
    
    # Pre-parse URL
    if not (url.startswith('http://') or url.startswith('https://')):
        # Ensure scheme for urllib parsing
        parsed_url = urllib.parse.urlparse('http://' + url)
    else:
        parsed_url = urllib.parse.urlparse(url)
        
    hostname = parsed_url.netloc or parsed_url.path
    if ':' in hostname:
        hostname = hostname.split(':')[0]
        
    # --- LEXICAL FEATURES ---
    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['hyphen_count'] = url.count('-')
    
    # Check for IP address
    ip_pattern = r'^(?:\d{1,3}\.){3}\d{1,3}$'
    features['has_ip'] = 1 if re.match(ip_pattern, hostname) else 0
    features['has_at'] = 1 if '@' in url else 0
    features['is_shortener'] = 1 if hostname.lower() in SHORTENER_DOMAINS else 0
    
    # Subdomain count: splits by dot, drops tld and main domain
    dot_splits = hostname.split('.')
    # e.g., 'sub.example.com' -> ['sub', 'example', 'com'] -> length 3 -> 1 subdomain
    features['subdomain_count'] = max(0, len(dot_splits) - 2)
    features['slash_count'] = url.count('/')
    features['prefix_suffix'] = 1 if '-' in hostname else 0
    
    # Sensitive words in URL path/query
    features['has_sensitive_words'] = 0
    url_lower = url.lower()
    for word in SENSITIVE_WORDS:
        if word in url_lower:
            features['has_sensitive_words'] = 1
            break

    # --- HOST-BASED FEATURES ---
    # 1. WHOIS domain age & expiry
    features['domain_age_days'] = None
    features['days_to_expiry'] = None
    
    if whois and not features['has_ip']:
        try:
            # Query WHOIS with timeout (default python-whois does not support timeout parameter directly,
            # but relies on standard socket timeout)
            socket.setdefaulttimeout(3.0)
            w = whois.whois(hostname)
            
            created = parse_date(w.get('creation_date'))
            expires = parse_date(w.get('expiration_date'))
            
            now = datetime.now()
            if created:
                age = (now - created).days
                features['domain_age_days'] = float(max(0, age))
            if expires:
                expiry = (expires - now).days
                features['days_to_expiry'] = float(max(0, expiry))
        except Exception as e:
            diagnostics['whois_error'] = str(e)
            
    # 2. SSL/TLS Verification
    features['ssl_valid'] = 0
    if url.startswith('https://') or not (url.startswith('http://')):
        try:
            context = ssl.create_default_context()
            context.timeout = 2.0
            with socket.create_connection((hostname, 443), timeout=2.0) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    ssock.getpeercert()
                    features['ssl_valid'] = 1
        except Exception as e:
            diagnostics['ssl_error'] = str(e)
            features['ssl_valid'] = 0
    else:
        # HTTP is standard and has invalid/no SSL context
        features['ssl_valid'] = 0

    # 3. Traffic / Popularity Rank
    features['is_popular'] = 1 if hostname.lower() in POPULAR_DOMAINS or any(hostname.lower().endswith('.' + pop) for pop in POPULAR_DOMAINS) else 0

    # --- CONTENT-BASED (HTML) FEATURES ---
    features['total_links'] = None
    features['external_links_ratio'] = None
    features['has_password_field'] = None
    features['external_favicon'] = None
    features['external_images_ratio'] = None
    features['disables_right_click'] = None
    
    try:
        # Fetch static page content
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishingDetector/1.0'}
        # Make a fast GET request, limit size to 1MB
        req_url = url if (url.startswith('http://') or url.startswith('https://')) else 'http://' + url
        response = requests.get(req_url, headers=headers, timeout=2.0, stream=True)
        
        # Read content up to 1MB to prevent processing huge pages
        html_content = response.raw.read(1024 * 1024)
        soup = bs4.BeautifulSoup(html_content, 'html.parser')
        
        # 1. Total Links & External Links Ratio
        anchors = soup.find_all('a', href=True)
        total_links = len(anchors)
        features['total_links'] = float(total_links)
        
        if total_links > 0:
            external_count = 0
            for a in anchors:
                href = a['href'].strip()
                # If absolute URL and doesn't match current host
                if (href.startswith('http://') or href.startswith('https://')) and hostname not in href:
                    external_count += 1
                elif href.startswith('//') and hostname not in href:
                    external_count += 1
            features['external_links_ratio'] = external_count / total_links
        else:
            features['external_links_ratio'] = 0.0

        # 2. Password Field
        pwd_inputs = soup.find_all('input', type='password')
        features['has_password_field'] = 1 if len(pwd_inputs) > 0 else 0
        
        # 3. Favicon
        fav_link = soup.find('link', rel=lambda x: x and 'icon' in x.lower(), href=True)
        if fav_link:
            href = fav_link['href'].strip()
            if (href.startswith('http://') or href.startswith('https://')) and hostname not in href:
                features['external_favicon'] = 1
            elif href.startswith('//') and hostname not in href:
                features['external_favicon'] = 1
            else:
                features['external_favicon'] = 0
        else:
            features['external_favicon'] = 0
            
        # 4. External Images Ratio
        images = soup.find_all('img', src=True)
        total_images = len(images)
        if total_images > 0:
            external_imgs = 0
            for img in images:
                src = img['src'].strip()
                if (src.startswith('http://') or src.startswith('https://')) and hostname not in src:
                    external_imgs += 1
                elif src.startswith('//') and hostname not in src:
                    external_imgs += 1
            features['external_images_ratio'] = external_imgs / total_images
        else:
            features['external_images_ratio'] = 0.0
            
        # 5. Right Click / context menu prevention check
        # Search script tags or inline tags for blocking syntax
        disables = 0
        scripts = soup.find_all('script')
        js_content = "".join([s.string for s in scripts if s.string])
        
        # Look for standard right-click block keywords
        blocking_patterns = [
            r'event\.button\s*==\s*2',
            r'contextmenu',
            r'preventDefault\(\)',
            r'oncontextmenu'
        ]
        
        for pattern in blocking_patterns:
            if re.search(pattern, js_content, re.IGNORECASE):
                disables = 1
                break
                
        # Also scan elements for inline handlers
        if not disables:
            for element in soup.find_all(True):
                if element.has_attr('oncontextmenu'):
                    disables = 1
                    break
        features['disables_right_click'] = disables
        
    except Exception as e:
        diagnostics['html_error'] = str(e)
        
    # --- DATA IMPUTATION ---
    # Substitute None/NaN with default medians
    for feature in FEATURE_NAMES:
        if features.get(feature) is None:
            features[feature] = MEDIAN_VALUES[feature]
            diagnostics[f'{feature}_imputed'] = True
            
    return features, diagnostics

if __name__ == '__main__':
    # Test on a few URLs
    test_urls = [
        'https://google.com',
        'http://testsafebrowsing.appspot.com',
        'https://github.com'
    ]
    for test_url in test_urls:
        print(f"\nExtracting features for: {test_url}")
        feats, diag = extract_features(test_url)
        for name in FEATURE_NAMES:
            print(f"  {name}: {feats[name]}")
        if diag:
            print(f"  Diagnostics: {diag}")

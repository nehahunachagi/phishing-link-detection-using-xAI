# src/feature_extraction.py
from urllib.parse import urlparse
import re
import socket
import whois
from datetime import datetime, timezone
import requests
from bs4 import BeautifulSoup
import concurrent.futures

def to_naive_dt(dt):
    """Convert a whois datetime (or list) to naive UTC datetime, or return None."""
    if isinstance(dt, list):
        dt = dt[0]
    if dt is None:
        return None
    # If timezone-aware, convert to UTC and drop tzinfo
    if getattr(dt, "tzinfo", None) is not None:
        try:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        except Exception:
            # if any problem converting, return None
            return None
    return dt

def extract_features(url):
    print("🟢 Starting feature extraction for:", url)

    # -------------------------
    # LAYER 1: URL STRUCTURE
    # -------------------------
    url_length = len(url)
    num_hyphens = url.count('-')
    num_at = url.count('@')
    num_digits = sum(c.isdigit() for c in url)
    host = urlparse(url).netloc
    num_dots = host.count('.')
    has_https = 1 if url.lower().startswith('https://') else 0
    ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', url)
    has_ip = 1 if ip_match else 0
    print("✅ Layer 1 complete")

    # -------------------------
    # LAYER 2: HOST & NETWORK
    # -------------------------
    domain_age = 0
    expiry_days = 0
    registrar_len = 0
    country_code = 0
    has_reverse_dns = 0

    try:
        print("⏳ Layer 2: Trying WHOIS lookup (will skip if slow)...")

        # Run WHOIS in a thread and timeout if slow
        def safe_whois(hostname):
            try:
                return whois.whois(hostname)
            except Exception:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(safe_whois, host)
            try:
                domain_info = future.result(timeout=3)
            except concurrent.futures.TimeoutError:
                print("⚠️ WHOIS timed out, skipping")
                domain_info = None

        # Extract dates safely and normalize timezone
        if domain_info is not None:
            creation_date = to_naive_dt(getattr(domain_info, "creation_date", None))
            if creation_date:
                domain_age = (datetime.utcnow() - creation_date).days

            exp_date = to_naive_dt(getattr(domain_info, "expiration_date", None))
            if exp_date:
                expiry_days = (exp_date - datetime.utcnow()).days

            registrar = getattr(domain_info, "registrar", None)
            if registrar:
                registrar_len = len(str(registrar))
    except Exception as e:
        print("❌ WHOIS error:", e)
        domain_info = None

    # IP and reverse DNS (safe)
    try:
        ip = socket.gethostbyname(host)
        try:
            socket.gethostbyaddr(ip)
            has_reverse_dns = 1
        except Exception:
            has_reverse_dns = 0
        first_octet = int(ip.split('.')[0])
        country_code = first_octet
    except Exception:
        pass

    print("✅ Layer 2 complete")

    # -------------------------
    # LAYER 3: HTML & SCRIPT ANALYSIS
    # -------------------------
    num_forms = 0
    external_form_action = 0
    num_scripts = 0
    has_eval = 0
    has_iframe = 0

    try:
        print("🌐 Layer 3: Starting HTML scan...")
        response = requests.get(url, timeout=3, headers={"User-Agent": "Mozilla/5.0"})
        html = response.text
        soup = BeautifulSoup(html, "html.parser")

        forms = soup.find_all("form")
        num_forms = len(forms)
        scripts = soup.find_all("script")
        num_scripts = len(scripts)

        for form in forms:
            action = form.get("action")
            if action and not action.startswith("/") and host not in str(action):
                external_form_action = 1
                break

        if re.search(r"eval\(", html, re.IGNORECASE):
            has_eval = 1
        if soup.find_all("iframe"):
            has_iframe = 1

    except Exception as e:
        print("⚠️ HTML analysis skipped due to error:", e)

    print("✅ All layers completed successfully!")

    # -------------------------
    # COMBINE ALL FEATURES
    # -------------------------
    return [
        # Layer 1 (7)
        url_length, num_hyphens, num_at, num_digits, num_dots, has_https, has_ip,
        # Layer 2 (5)
        domain_age, expiry_days, registrar_len, country_code, has_reverse_dns,
        # Layer 3 (5)
        num_forms, external_form_action, num_scripts, has_eval, has_iframe
    ]

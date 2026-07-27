# src/html_features.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

def extract_html_features(url):
    features = {
        "num_links": 0,
        "num_iframes": 0,
        "has_login_form": 0,
        "has_password_field": 0,
        "num_external_links": 0,
        "num_scripts": 0,
        "has_suspicious_keywords": 0,
        "page_length": 0
    }

    try:
        # 1️⃣ Fetch the webpage
        response = requests.get(url, timeout=5)
        html = response.text
        soup = BeautifulSoup(html, "html.parser")

        # 2️⃣ Count total links
        links = soup.find_all("a", href=True)
        features["num_links"] = len(links)

        # 3️⃣ Count iframes
        features["num_iframes"] = len(soup.find_all("iframe"))

        # 4️⃣ Detect forms (like login or password forms)
        forms = soup.find_all("form")
        for form in forms:
            if "login" in str(form).lower():
                features["has_login_form"] = 1
            if "password" in str(form).lower():
                features["has_password_field"] = 1

        # 5️⃣ External links count
        domain = urlparse(url).netloc
        external_links = [
            a["href"] for a in links if domain not in a["href"]
        ]
        features["num_external_links"] = len(external_links)

        # 6️⃣ Scripts
        features["num_scripts"] = len(soup.find_all("script"))

        # 7️⃣ Suspicious words (common in phishing pages)
        suspicious_words = ["verify", "update", "bank", "account", "login", "secure"]
        html_lower = html.lower()
        if any(word in html_lower for word in suspicious_words):
            features["has_suspicious_keywords"] = 1

        # 8️⃣ Page length (approx. size of HTML)
        features["page_length"] = len(html)

    except Exception as e:
        print(f"Error fetching {url}: {e}")

    return features

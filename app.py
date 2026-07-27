# app.py  (updated with Risk Level)
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import os
import numpy as np
from joblib import load

from src.feature_extraction import extract_features
from src.explain_model import explain_with_coeffs
from src.html_features import extract_html_features


app = Flask(__name__)
CORS(app)

MODEL_PATH = os.path.join("model", "model.joblib")
model = None

# Try to load the trained model
if os.path.exists(MODEL_PATH):
    model = load(MODEL_PATH)
    print("Model loaded from", MODEL_PATH)
else:
    print("Model not found at", MODEL_PATH, "- run src/model_train.py first")

@app.route('/')
def home():
    return render_template('index.html')


# ---------------------- UTILITY ----------------------
def get_risk_level(confidence):
    """Convert confidence to qualitative risk."""
    if confidence < 0.5:
        return "Low"
    elif confidence < 0.85:
        return "Medium"
    else:
        return "High"


# ---------------------- NORMAL SCAN ----------------------
@app.route('/check', methods=['POST'])
def check_url():
    print("🚀 /check route called!")
    print("Received URL from frontend:", request.get_json())

    data = request.get_json() or {}
    url = data.get('url', '').strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    feats = extract_features(url)
    print("✅ Feature extraction done!")
    X = np.array(feats).reshape(1, -1)

    if model is None:
        return jsonify({
            "url": url,
            "verdict": "unknown",
            "confidence": 0.0,
            "risk_level": "Low",
            "reasons": ["Model not found. Train model using src/model_train.py"]
        })

    pred = int(model.predict(X)[0])
    proba = model.predict_proba(X)[0]
    try:
        idx_phish = list(model.classes_).index(1)
    except ValueError:
        idx_phish = 1 if len(proba) > 1 else 0

    phish_prob = float(proba[idx_phish])
    verdict = "phishing" if pred == 1 else "safe"

    # Basic reasons
    reasons = []
    if not url.lower().startswith("https://"):
        reasons.append("No HTTPS")
    if len(url) > 80:
        reasons.append("Very long URL")
    if url.count('-') > 2:
        reasons.append("Many hyphens")
    if feats[6] == 1:
        reasons.append("IP address in URL")

    risk_level = get_risk_level(phish_prob)

    return jsonify({
        "url": url,
        "verdict": verdict,
        "confidence": round(phish_prob, 4),
        "risk_level": risk_level,
        "reasons": reasons
    })


# ---------------------- DEEP SCAN (HTML) ----------------------
@app.route('/deep_check', methods=['POST'])
def deep_check():
    """Performs deeper scan with HTML analysis."""
    data = request.get_json() or {}
    url = data.get('url', '').strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    # Extract both URL and HTML features
    html_feats = extract_html_features(url)
    print("🔍 Deep HTML Features:", html_feats)

    # Use normal URL features for prediction (same model)
    feats = extract_features(url)
    X = np.array(feats).reshape(1, -1)

    if model is None:
        return jsonify({
            "url": url,
            "verdict": "unknown",
            "confidence": 0.0,
            "risk_level": "Low",
            "reasons": ["Model not found. Train model using src/model_train.py"]
        })

    pred = int(model.predict(X)[0])
    proba = model.predict_proba(X)[0]
    try:
        idx_phish = list(model.classes_).index(1)
    except ValueError:
        idx_phish = 1 if len(proba) > 1 else 0

    phish_prob = float(proba[idx_phish])
    verdict = "phishing" if pred == 1 else "safe"

    # Combine normal + HTML clues for explanation
    reasons = []
    if not url.lower().startswith("https://"):
        reasons.append("No HTTPS")
    if len(url) > 80:
        reasons.append("Very long URL")
    if url.count('-') > 2:
        reasons.append("Many hyphens")
    if feats[6] == 1:
        reasons.append("IP address in URL")

    # Add extra HTML-based clues
    if html_feats.get('has_login_form'):
        reasons.append("Login form detected")
    if html_feats.get('num_iframes', 0) > 0:
        reasons.append(f"{html_feats['num_iframes']} iframe(s) found")
    if html_feats.get('keyword_score', 0) > 0:
        reasons.append("Suspicious words in page content")

    risk_level = get_risk_level(phish_prob)

    return jsonify({
        "url": url,
        "verdict": verdict,
        "confidence": round(phish_prob, 4),
        "risk_level": risk_level,
        "reasons": reasons or ["No suspicious elements found (Deep Scan)"]
    })


# ---------------------- SHAP EXPLAINABILITY ----------------------
@app.route('/explain', methods=['POST'])
def explain():
    """Explainable AI: feature contributions."""
    data = request.get_json() or {}
    url = data.get('url', '').strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    if model is None:
        return jsonify({"error": "Model not loaded"}), 500

    feats = extract_features(url)
    explanation = explain_with_coeffs(model, feats)
    return jsonify({"explanation": explanation[:5]})


if __name__ == "__main__":
    app.run(debug=True)

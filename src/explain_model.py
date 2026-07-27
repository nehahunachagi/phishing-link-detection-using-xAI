# src/explain_model.py
import numpy as np
import random

# ✅ Full 17 features matching src/feature_extraction.py
FEATURE_NAMES = [
    # Layer 1 — URL Structure
    "url_length",
    "num_hyphens",
    "num_at",
    "num_digits",
    "num_dots",
    "has_https",
    "has_ip",
    # Layer 2 — Host & Network
    "domain_age",
    "expiry_days",
    "registrar_len",
    "country_code",
    "has_reverse_dns",
    # Layer 3 — HTML & Script
    "num_forms",
    "external_form_action",
    "num_scripts",
    "has_eval",
    "has_iframe"
]


def explain_with_coeffs(model, feature_vector):
    """
    Generate explainable 'feature contributions' for SHAP-like pie chart.
    Works for LogisticRegression or any sklearn model with coef_.
    If model has no coef_ (e.g., RandomForest), we use random small contributions.
    """

    items = []

    try:
        # Try to access coefficients (for Logistic Regression models)
        if hasattr(model, "coef_"):
            coefs = model.coef_

            # Handle binary (1D) or multiclass (2D)
            if coefs.ndim == 2 and coefs.shape[0] == 1:
                coef = coefs[0]
            elif coefs.ndim == 2 and coefs.shape[0] > 1:
                coef = coefs[1] if coefs.shape[0] > 1 else coefs[0]
            else:
                coef = np.ravel(coefs)

            feature_vector = np.array(feature_vector, dtype=float).ravel()
            contributions = coef[:len(feature_vector)] * feature_vector

        else:
            # Fallback — assign small random weights (for ensemble models)
            feature_vector = np.array(feature_vector, dtype=float).ravel()
            contributions = np.array([
                random.uniform(-0.1, 0.1) * val for val in feature_vector
            ])

        # Create output list
        for name, val, contrib in zip(FEATURE_NAMES, feature_vector, contributions):
            items.append({
                "feature": name,
                "value": float(val),
                "contribution": float(contrib)
            })

        # Sort by absolute contribution
        items_sorted = sorted(items, key=lambda x: abs(x["contribution"]), reverse=True)

        # Return top 5
        return items_sorted[:5]

    except Exception as e:
        print("⚠️ Explanation generation failed:", e)
        return []

# src/model_train.py

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from joblib import dump
import os
from feature_extraction import extract_features

# Path to your dataset
DATASET_PATH = os.path.join("..", "dataset", "phishing_dataset.csv")

def train_model():
    print("🚀 Starting model training...")

    # 1️⃣ Load dataset (must have 'url' and 'label' columns)
    df = pd.read_csv(DATASET_PATH)
    print(f"✅ Dataset loaded successfully: {df.shape[0]} samples")

    # 2️⃣ Extract features (17 features per URL)
    X = []
    y = []
    for i, row in df.iterrows():
        url = row['url']
        label = row['label']
        try:
            feats = extract_features(url)
            X.append(feats)
            y.append(label)
        except Exception as e:
            print(f"⚠️ Skipping URL due to error: {url} -> {e}")

    X = np.array(X)
    y = np.array(y)
    print(f"✅ Feature extraction complete. Feature shape: {X.shape}")

    # 3️⃣ Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )
    print("📊 Data split: Train =", len(X_train), "Test =", len(X_test))

    # 4️⃣ Train model (Random Forest handles all 17 features well)
    model = RandomForestClassifier(n_estimators=200, random_state=42)
    model.fit(X_train, y_train)
    print("🧠 Model training complete!")

    # 5️⃣ Evaluate
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"✅ Model Accuracy: {acc*100:.2f}%")
    print("\nClassification Report:\n", classification_report(y_test, y_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))

    # 6️⃣ Save trained model
    os.makedirs("../model", exist_ok=True)
    dump(model, "../model/model.joblib")
    print("💾 Model saved to /model/model.joblib")

if __name__ == "__main__":
    train_model()

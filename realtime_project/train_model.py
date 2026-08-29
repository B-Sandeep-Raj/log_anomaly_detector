import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from scipy.sparse import hstack
import pickle

df = pd.read_csv("collected_logs.csv")
df = df.dropna(subset=["source", "message"])

# Combine text fields for TF-IDF
df["text"] = df["source"].astype(str) + " " + df["message"].astype(str)

vectorizer = TfidfVectorizer(max_features=100)
text_features = vectorizer.fit_transform(df["text"])

# Numeric features
numeric_features = df[["event_id", "severity"]].fillna(0).values

# Combine text + numeric
X = hstack([text_features, numeric_features])

print(f"Training on {X.shape[0]} samples with {X.shape[1]} features...")

model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
model.fit(X)

# Save model and vectorizer
with open("isolation_forest_model.pkl", "wb") as f:
    pickle.dump(model, f)
with open("vectorizer.pkl", "wb") as f:
    pickle.dump(vectorizer, f)

print("Model trained and saved: isolation_forest_model.pkl, vectorizer.pkl")

# Quick check: how many anomalies did it flag on training data?
preds = model.predict(X)
n_anomalies = (preds == -1).sum()
print(f"Flagged {n_anomalies} anomalies out of {X.shape[0]} logs ({n_anomalies/X.shape[0]*100:.1f}%)")
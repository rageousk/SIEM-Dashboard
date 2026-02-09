import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
import os

os.makedirs("models", exist_ok=True)

# Fake normal traffic training data
X = np.random.normal(0, 1, (1000, 2))

model = IsolationForest(contamination=0.05)
model.fit(X)

joblib.dump(model, "models/isolation_forest.pkl")

print("✅ Model trained and saved!")

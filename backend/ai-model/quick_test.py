# Quick model verification
import pickle
import numpy as np
import warnings
warnings.filterwarnings('ignore')

model = pickle.load(open('isolation_forest_model.pkl', 'rb'))
scaler = pickle.load(open('feature_scaler.pkl', 'rb'))

# Features: [failed_logins, bytes_out, connections, travel_mph, hour, is_weekend]
tests = [
    ('Normal Traffic',     [0, 5000, 2, 0, 10, 0]),
    ('Brute Force',        [25, 0, 25, 0, 14, 0]),
    ('Impossible Travel',  [0, 1000, 1, 12000, 9, 0]),
    ('Data Exfil 250MB',   [0, 250000000, 2, 0, 15, 0]),
    ('Port Scan',          [0, 0, 15, 0, 3, 0]),
    ('After Hours 3AM',    [1, 10000, 3, 0, 3, 0]),
]

print('='*60)
print('MODEL TEST RESULTS')
print('='*60)
print(f"{'Scenario':<20} {'Result':<10} {'Score':<10}")
print('-'*60)

for name, features in tests:
    X_scaled = scaler.transform([features])
    pred = model.predict(X_scaled)[0]
    score = model.score_samples(X_scaled)[0]
    result = 'ANOMALY' if pred == -1 else 'NORMAL'
    print(f'{name:<20} {result:<10} {score:.4f}')

print('='*60)
print('Lower score = More anomalous')
print('='*60)

"""
Real-time Scoring Service for SIEM Dashboard
Flask API that scores new logs using the trained Isolation Forest model.

Run with: python scoring_service.py
Endpoint: POST http://localhost:5001/score
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import json
import os

app = Flask(__name__)
CORS(app)

# Load model and scaler at startup
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'isolation_forest_model.pkl')
SCALER_PATH = os.path.join(os.path.dirname(__file__), 'feature_scaler.pkl')
IP_DB_PATH = os.path.join(os.path.dirname(__file__), 'ip_reputation_db.json')

print("Loading model, scaler, and IP database...")
model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)

# Load IP reputation database for priority calculation
with open(IP_DB_PATH, 'r') as f:
    ip_reputation_db = json.load(f)
print(f"Loaded successfully! ({len(ip_reputation_db)} IPs in threat intel)")


# Priority Score Weights
PRIVILEGE_WEIGHTS = {
    "Critical": 25,
    "High": 18,
    "Medium": 10,
    "Low": 5,
    "None": 0
}

ATTACK_WEIGHTS = {
    "Beaconing": 15,
    "Data Exfiltration": 14,
    "Impossible Travel": 12,
    "Brute Force": 10,
    "Port Scan": 8,
    "After Hours": 6,
    "Normal": 0
}


def calculate_risk_score(anomaly_score):
    """Invert anomaly_score so higher = more risky"""
    return 100 - anomaly_score


def calculate_priority_score(risk_score, privilege, dest_ip, label):
    """
    Calculate priority score (0-100) based on multiple factors.
    Higher = more urgent, investigate first.
    """
    ip_info = ip_reputation_db.get(dest_ip, {})
    ip_risk = ip_info.get('risk_score', 50)
    
    priv_weight = PRIVILEGE_WEIGHTS.get(privilege, 5)
    attack_weight = ATTACK_WEIGHTS.get(label, 0)
    
    priority = (
        (risk_score * 0.40) +
        (priv_weight * 1.0) +
        (ip_risk * 0.20) +
        (attack_weight * 1.0)
    )
    
    return int(max(0, min(100, priority)))


def calculate_severity(risk_score, threat_flags, label):
    """
    Calculate severity level based on risk score and threat flags.
    Returns: critical, high, medium, low
    """
    if risk_score > 75 or threat_flags >= 3 or label == "Beaconing":
        return "critical"
    if risk_score > 50 or threat_flags >= 2:
        return "high"
    if risk_score > 30 or threat_flags >= 1:
        return "medium"
    return "low"


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy", 
        "model_loaded": True,
        "ip_database_size": len(ip_reputation_db)
    })


@app.route('/score', methods=['POST'])
def score_log():
    """
    Score a single log entry with full analysis.
    
    Expected JSON input:
    {
        "failed_login_count_1min": 25,
        "bytes_out_sum_10min": 500,
        "connection_count_1min": 3,
        "travel_speed_mph": 0,
        "hour_of_day": 14,
        "is_weekend": false,
        "privilege": "High",
        "dest_ip": "185.220.101.45",
        "label": "Brute Force",
        "threat_flags": 2
    }
    
    Returns:
    {
        "anomaly_prediction": -1,
        "anomaly_score": 23,
        "anomaly_score_raw": -0.68,
        "risk_score": 77,
        "priority_score": 85,
        "severity": "critical"
    }
    """
    try:
        data = request.json
        
        features = np.array([[
            data.get('failed_login_count_1min', 0),
            data.get('bytes_out_sum_10min', 0),
            data.get('connection_count_1min', 0),
            data.get('travel_speed_mph', 0),
            data.get('hour_of_day', 12),
            1 if data.get('is_weekend', False) else 0
        ]])
        
        scaled_features = scaler.transform(features)
        prediction = model.predict(scaled_features)[0]
        score_raw = model.decision_function(scaled_features)[0]
        
        anomaly_score = int((score_raw + 0.5) * 100)
        anomaly_score = max(0, min(100, anomaly_score))
        
        risk_score = calculate_risk_score(anomaly_score)
        
        privilege = data.get('privilege', 'Medium')
        dest_ip = data.get('dest_ip', '')
        label = data.get('label', 'Normal')
        threat_flags = data.get('threat_flags', 0)
        
        priority_score = calculate_priority_score(risk_score, privilege, dest_ip, label)
        severity = calculate_severity(risk_score, threat_flags, label)
        
        return jsonify({
            "anomaly_prediction": int(prediction),
            "anomaly_score": anomaly_score,
            "anomaly_score_raw": float(round(score_raw, 4)),
            "risk_score": risk_score,
            "priority_score": priority_score,
            "severity": severity
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route('/score/batch', methods=['POST'])
def score_batch():
    """Score multiple logs at once."""
    try:
        logs = request.json.get('logs', [])
        results = []
        
        for log in logs:
            features = np.array([[
                log.get('failed_login_count_1min', 0),
                log.get('bytes_out_sum_10min', 0),
                log.get('connection_count_1min', 0),
                log.get('travel_speed_mph', 0),
                log.get('hour_of_day', 12),
                1 if log.get('is_weekend', False) else 0
            ]])
            
            scaled = scaler.transform(features)
            prediction = model.predict(scaled)[0]
            score_raw = model.decision_function(scaled)[0]
            
            anomaly_score = int((score_raw + 0.5) * 100)
            anomaly_score = max(0, min(100, anomaly_score))
            risk_score = calculate_risk_score(anomaly_score)
            
            privilege = log.get('privilege', 'Medium')
            dest_ip = log.get('dest_ip', '')
            label = log.get('label', 'Normal')
            threat_flags = log.get('threat_flags', 0)
            
            priority_score = calculate_priority_score(risk_score, privilege, dest_ip, label)
            severity = calculate_severity(risk_score, threat_flags, label)
            
            results.append({
                "anomaly_prediction": int(prediction),
                "anomaly_score": anomaly_score,
                "anomaly_score_raw": float(round(score_raw, 4)),
                "risk_score": risk_score,
                "priority_score": priority_score,
                "severity": severity
            })
        
        return jsonify({"results": results})
        
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route('/ip/<ip_address>', methods=['GET'])
def get_ip_info(ip_address):
    """Lookup IP in threat intel database."""
    if ip_address in ip_reputation_db:
        return jsonify(ip_reputation_db[ip_address])
    return jsonify({"error": "IP not found"}), 404


if __name__ == '__main__':
    print("\n" + "="*50)
    print("SIEM Scoring Service")
    print("="*50)
    print("Endpoints:")
    print("  GET  /health       - Health check")
    print("  POST /score        - Score single log")
    print("  POST /score/batch  - Score multiple logs")
    print("  GET  /ip/<ip>      - IP threat intel lookup")
    print("="*50)
    print("\nScoring returns:")
    print("  - anomaly_score    (0-100, lower = more suspicious)")
    print("  - risk_score       (0-100, higher = more risky)")
    print("  - priority_score   (0-100, higher = investigate first)")
    print("  - severity         (critical/high/medium/low)")
    print("="*50 + "\n")
    
    app.run(host='0.0.0.0', port=5001, debug=True)


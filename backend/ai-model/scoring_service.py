"""
Real-time Scoring Service for SIEM Dashboard
Flask API that scores new logs using the trained Isolation Forest model.

Run with: python scoring_service.py
Endpoint: POST http://localhost:5000/score
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import json
import os
from dotenv import load_dotenv # type: ignore
from pymongo import MongoClient
from bson import ObjectId

load_dotenv()

app = Flask(__name__)
CORS(app)

# MongoDB Connection
MONGODB_URI = os.environ.get("MONGODB_URI")
mongo_client = None
db = None

if MONGODB_URI:
    try:
        mongo_client = MongoClient(MONGODB_URI)
        db = mongo_client["siem_Dashboard"]
        mongo_client.admin.command('ping')
        print("Connected to MongoDB Atlas successfully!")
    except Exception as e:
        print(f"Could not connect to MongoDB: {e}")
        mongo_client = None
        db = None
else:
    print("MONGODB_URI not set. MongoDB features disabled.")

# Load model and scaler at startup
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'model', 'isolation_forest_model.pkl')
SCALER_PATH = os.path.join(os.path.dirname(__file__), 'model', 'feature_scaler.pkl')
IP_DB_PATH = os.path.join(os.path.dirname(__file__), 'data', 'ip_reputation_db.json')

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


@app.route('/incidents', methods=['GET'])
def get_incidents():
    """Get incidents from MongoDB with pagination."""
    if db is None:
        return jsonify({"error": "MongoDB not connected"}), 500
    
    try:
        limit = int(request.args.get('limit', 100))
        skip = int(request.args.get('skip', 0))
        
        incidents = list(db.incidents.find({}, {'_id': 0}).skip(skip).limit(limit))
        
        for inc in incidents:
            src_ip = inc.get('source_ip')
            if src_ip and src_ip in ip_reputation_db:
                ip_data = ip_reputation_db[src_ip]
                inc['ip_country'] = ip_data.get('country')
                inc['ip_city'] = ip_data.get('city')
                inc['ip_location'] = ip_data.get('location')
                inc['ip_isp'] = ip_data.get('isp')
            
            dst_ip = inc.get('dest_ip')
            if dst_ip and dst_ip in ip_reputation_db:
                ip_data = ip_reputation_db[dst_ip]
                inc['dest_ip_country'] = ip_data.get('country')
                inc['dest_ip_city'] = ip_data.get('city')
        
        return jsonify(incidents)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/incidents/count', methods=['GET'])
def get_incidents_count():
    """Get total count of incidents in MongoDB."""
    if db is None:
        return jsonify({"error": "MongoDB not connected"}), 500
    
    try:
        count = db.incidents.count_documents({})
        return jsonify({"count": count})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/threat-intel', methods=['GET'])
def get_threat_intel():
    """Get all threat intel IPs from local database."""
    try:
        return jsonify(list(ip_reputation_db.values()))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/threat-intel/<ip_address>', methods=['GET'])
def get_threat_intel_ip(ip_address):
    """Get threat intel for specific IP."""
    if ip_address in ip_reputation_db:
        return jsonify(ip_reputation_db[ip_address])
    return jsonify({"error": "IP not found in threat intel"}), 404


@app.route('/ip-info/<ip_address>', methods=['GET'])
def get_ip_full_info(ip_address):
    """Get full IP info from both MongoDB incidents and local threat intel."""
    result = {"ip": ip_address}
    
    if ip_address in ip_reputation_db:
        ip_data = ip_reputation_db[ip_address]
        result["country"] = ip_data.get("country")
        result["country_code"] = ip_data.get("country_code")
        result["city"] = ip_data.get("city")
        if "location" in ip_data:
            result["location"] = ip_data["location"]
        result["isp"] = ip_data.get("isp")
        result["risk_score"] = ip_data.get("risk_score")
        result["threat_type"] = ip_data.get("threat_type")
        result["is_tor_node"] = ip_data.get("is_tor_node")
        result["is_vpn"] = ip_data.get("is_vpn")
    
    if db is not None:
        try:
            incident = db.incidents.find_one({"source_ip": ip_address}, {"_id": 0, "timestamp": 1, "label": 1, "severity": 1, "user": 1})
            if incident:
                result["last_incident"] = incident
        except:
            pass
    
    return jsonify(result)


if __name__ == '__main__':
    print("\n" + "="*50)
    print("SIEM Scoring Service")
    print("="*50)
    print("Endpoints:")
    print("  GET  /health            - Health check")
    print("  POST /score             - Score single log")
    print("  POST /score/batch      - Score multiple logs")
    print("  GET  /ip/<ip>          - IP threat intel lookup")
    print("  GET  /incidents         - Get incidents (paginated)")
    print("  GET  /incidents/count   - Get total incidents count")
    print("  GET  /threat-intel      - Get all threat intel")
    print("  GET  /threat-intel/<ip> - Get threat intel for IP")
    print("  GET  /ip-info/<ip>      - Get full IP info (both sources)")
    print("="*50)
    print("\nScoring returns:")
    print("  - anomaly_score    (0-100, lower = more suspicious)")
    print("  - risk_score       (0-100, higher = more risky)")
    print("  - priority_score   (0-100, higher = investigate first)")
    print("  - severity         (critical/high/medium/low)")
    print("="*50 + "\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)


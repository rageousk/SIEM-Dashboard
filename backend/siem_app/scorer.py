"""
ML Scoring Module - Isolated Forest for SIEM anomaly detection.
Used by both the main Flask app and scoring utilities.
"""

import joblib
import numpy as np
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Model paths
MODEL_DIR = Path(__file__).parent.parent / "ai-model" / "model"
DATA_DIR = Path(__file__).parent.parent / "ai-model" / "data"

MODEL_PATH = MODEL_DIR / "isolation_forest_model.pkl"
SCALER_PATH = MODEL_DIR / "feature_scaler.pkl"
IP_DB_PATH = DATA_DIR / "ip_reputation_db.json"

# Load model and scaler once at module import
_model: Any = None
_scaler: Any = None
_ip_db: Dict[str, Any] | None = None


def load_models() -> Tuple[Any, Any, Dict[str, Any]]:
    """Lazy load ML models and IP database."""
    global _model, _scaler, _ip_db
    
    if _model is None:
        print("Loading ML models and IP database...")
        _model = joblib.load(MODEL_PATH)
        _scaler = joblib.load(SCALER_PATH)
        
        with open(IP_DB_PATH, 'r') as f:
            _ip_db = json.load(f)
        
    assert _model is not None and _scaler is not None and _ip_db is not None
    print(f"✓ Models loaded. IP database: {len(_ip_db)} entries")
    return _model, _scaler, _ip_db


# Priority and severity weights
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


def calculate_risk_score(anomaly_score: int | float) -> int:
    """Invert anomaly_score so higher = more risky (0-100)."""
    return int(100 - anomaly_score)


def calculate_priority_score(risk_score: int | float, privilege: str, dest_ip: str, label: str) -> int:
    """
    Calculate priority score (0-100).
    Higher = more urgent, investigate first.
    
    Factors:
    - Risk score (40%)
    - Privilege level (25%)
    - IP reputation (20%)
    - Attack type (15%)
    """
    _, _, ip_db = load_models()
    
    ip_info = ip_db.get(dest_ip, {})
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


def calculate_severity(
    risk_score: int | float,
    threat_flags: int,
    label: str,
    source_ip: str = "",
    dest_ip: str = "",
) -> str:
    """
    Calculate severity: critical, high, medium, low.

    Behavioral rules (ML risk score + attack flags) set a base severity.
    IP reputation then acts as a floor — a known-bad IP cannot produce
    severity below its reputation threshold:

      IP risk >= 90  → floor is "high"   (C2 servers, heavy brute-force)
      IP risk >= 75  → floor is "medium" (data-exfil, port-scan recon)
      IP risk >= 50  → floor is "low"

    The higher of behavioral severity and IP floor wins.
    """
    SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    RANK_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}

    # --- behavioral severity ---
    if risk_score > 75 or threat_flags >= 3 or label == "Beaconing":
        behavioral = "critical"
    elif risk_score > 50 or threat_flags >= 2:
        behavioral = "high"
    elif risk_score > 30 or threat_flags >= 1:
        behavioral = "medium"
    else:
        behavioral = "low"

    # --- IP reputation floor ---
    _, _, ip_db = load_models()
    ip_floor_rank = 0
    for ip in (source_ip, dest_ip):
        if ip:
            ip_risk = ip_db.get(ip, {}).get("risk_score", 0)
            if ip_risk >= 90:
                ip_floor_rank = max(ip_floor_rank, SEVERITY_RANK["high"])
            elif ip_risk >= 75:
                ip_floor_rank = max(ip_floor_rank, SEVERITY_RANK["medium"])
            elif ip_risk >= 50:
                ip_floor_rank = max(ip_floor_rank, SEVERITY_RANK["low"])

    final_rank = max(SEVERITY_RANK[behavioral], ip_floor_rank)
    return RANK_SEVERITY.get(final_rank, "low")


def score_log(log_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Score a single log entry.
    
    Args:
        log_data (dict): Must contain these keys:
            - failed_login_count_1min
            - bytes_out_sum_10min
            - connection_count_1min
            - travel_speed_mph
            - hour_of_day
            - is_weekend
            - privilege
            - dest_ip
            - label (attack type)
            - threat_flags
    
    Returns:
        dict: Scoring results including anomaly_score, risk_score, priority_score, severity
    """
    model, scaler, _ = load_models()
    
    features = np.array([[
        log_data.get('failed_login_count_1min', 0),
        log_data.get('bytes_out_sum_10min', 0),
        log_data.get('connection_count_1min', 0),
        log_data.get('travel_speed_mph', 0),
        log_data.get('hour_of_day', 12),
        1 if log_data.get('is_weekend', False) else 0
    ]])
    
    scaled_features = scaler.transform(features)
    prediction = model.predict(scaled_features)[0]
    score_raw = model.decision_function(scaled_features)[0]
    
    # Normalize anomaly score to 0-100 (lower = more suspicious)
    anomaly_score = int((score_raw + 0.5) * 100)
    anomaly_score = max(0, min(100, anomaly_score))
    
    risk_score = calculate_risk_score(anomaly_score)
    
    privilege = log_data.get('privilege', 'Medium')
    source_ip = log_data.get('source_ip', '')
    dest_ip = log_data.get('dest_ip', '')
    label = log_data.get('label', 'Normal')
    threat_flags = log_data.get('threat_flags', 0)

    priority_score = calculate_priority_score(risk_score, privilege, dest_ip, label)
    severity = calculate_severity(risk_score, threat_flags, label, source_ip, dest_ip)
    
    return {
        "anomaly_prediction": int(prediction),
        "anomaly_score": anomaly_score,
        "anomaly_score_raw": float(round(score_raw, 4)),
        "risk_score": risk_score,
        "priority_score": priority_score,
        "severity": severity
    }


def score_batch(logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Score multiple logs at once."""
    return [score_log(log) for log in logs]


def get_ip_reputation(ip_address: str) -> Dict[str, Any] | None:
    """Look up IP in threat intelligence database."""
    _, _, ip_db = load_models()
    return ip_db.get(ip_address, None)

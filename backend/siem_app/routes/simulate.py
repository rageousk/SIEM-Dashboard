"""
Live Incident Simulator
Triggered by the frontend Refresh button.
Randomly generates 0, 2, 3 or 4 new incidents with live-ish timestamps
(1â€“5 minutes before now). When 2+ incidents are generated, one is always
a blocked-IP connection attempt auto-closed by SIEM-AutoBlock.
"""

import csv
import json
import os
import random
import string
from datetime import datetime, timedelta

from flask import jsonify
from flask.views import MethodView
from flask_smorest import Blueprint
from flask_jwt_extended import jwt_required

from ..db import get_db

blp = Blueprint("simulate", __name__, url_prefix="/api", description="Incident Simulation APIs")

CSV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "..", "ai-model", "data", "anomaly_scores.csv"
)
IP_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "..", "ai-model", "data", "ip_reputation_db.json"
)

# How many incidents to create per refresh:
# weights â†’ 0 incidents: 20%, 2: 35%, 3: 30%, 4: 15%
_COUNT_CHOICES  = [0, 2, 3, 4]
_COUNT_WEIGHTS  = [20, 35, 30, 15]


def _live_ts(now: datetime) -> datetime:
    """Return a timestamp 1â€“5 minutes before now (same day, live feel)."""
    return now - timedelta(seconds=random.randint(60, 300))


# Attack label â†’ incident_name template
LABEL_NAMES = {
    "Brute Force":        "Brute Force Credential Attack",
    "Data Exfiltration":  "Suspected Data Exfiltration",
    "Port Scan":          "Internal Network Port Scan",
    "Impossible Travel":  "Impossible Travel Detected",
    "Beaconing":          "C2 Beaconing Pattern",
    "After Hours":        "After-Hours Access Anomaly",
    "Normal":             "Anomalous Baseline Deviation",
}


def _rand_suffix(n=6):
    return "".join(random.choices(string.ascii_uppercase + string.digits, k=n))


def _load_csv_pool():
    """Return rows from CSV, separating attack/medium+ rows from Normal+low rows."""
    pool = {"priority": [], "normal": []}
    try:
        with open(CSV_PATH, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                label = row.get("label", "Normal")
                sev = row.get("severity", "low").lower()
                if label != "Normal" or sev in ("critical", "high", "medium"):
                    pool["priority"].append(row)
                else:
                    pool["normal"].append(row)
    except Exception:
        pass
    return pool


def _build_incident(row, incident_id: str, now: datetime, idx: int, blocked_ip: str | None = None) -> dict:
    """Build a complete incident dict from a CSV row, using pre-computed scores."""
    ts = _live_ts(now)
    label = row.get("label", "Normal")

    try:
        anomaly_score     = float(row["anomaly_score"])
        anomaly_score_raw = float(row["anomaly_score_raw"])
        risk_score        = float(row["risk_score"])
        priority_score    = float(row["priority_score"])
    except (KeyError, ValueError):
        anomaly_score, anomaly_score_raw = 60.0, -0.50
        risk_score, priority_score = 45.0, 30.0

    severity = row.get("severity", "medium").lower()
    if label == "Normal" and severity in ("low", "informational"):
        severity = "informational"

    source_ip = blocked_ip if blocked_ip else row.get("source_ip", "192.168.1.100")

    return {
        "_id":                      f"sim_{incident_id}_{_rand_suffix()}",
        "incident_id":              incident_id,
        "incident_name":            LABEL_NAMES.get(label, f"{label} Incident"),
        "timestamp":                ts.isoformat() + "Z",
        "source_ip":                source_ip,
        "dest_ip":                  row.get("dest_ip", "8.8.8.8"),
        "user":                     row.get("user", "unknown"),
        "role":                     row.get("role", "Unknown"),
        "privilege":                row.get("privilege", "Low"),
        "failed_login_count_1min":  float(row.get("failed_login_count_1min") or 0),
        "bytes_out_sum_10min":      float(row.get("bytes_out_sum_10min") or 0),
        "connection_count_1min":    float(row.get("connection_count_1min") or 1),
        "travel_speed_mph":         float(row.get("travel_speed_mph") or 0),
        "hour_of_day":              ts.hour,
        "is_weekend":               ts.weekday() >= 5,
        "label":                    label,
        "anomaly_prediction":       int(float(row.get("anomaly_prediction") or -1)),
        "anomaly_score":            anomaly_score,
        "anomaly_score_raw":        anomaly_score_raw,
        "risk_score":               risk_score,
        "priority_score":           priority_score,
        "severity":                 severity,
        "flag_brute_force":         int(float(row.get("flag_brute_force") or 0)),
        "flag_impossible_travel":   int(float(row.get("flag_impossible_travel") or 0)),
        "flag_data_exfiltration":   int(float(row.get("flag_data_exfiltration") or 0)),
        "flag_port_scan":           int(float(row.get("flag_port_scan") or 0)),
        "flag_after_hours":         int(float(row.get("flag_after_hours") or 0)),
        "threat_flags":             int(float(row.get("threat_flags") or 0)),
        "status":                   "closed" if blocked_ip else "new",
        "assigned_to":              "AI_SIEM_PROXY" if blocked_ip else None,
        "resolved_by":              "AI_SIEM_PROXY" if blocked_ip else None,
        "resolved_at":              now.isoformat() + "Z" if blocked_ip else None,
        "resolution":               "Auto-closed: Blocked IP connection attempt" if blocked_ip else None,
        "resolution_reason":        "Blocked IP" if blocked_ip else None,
        "classification":           "Informational, expected activity - Confirmed activity" if blocked_ip else None,
        "comment":                  f"Automatically closed by AI_SIEM_PROXY. Blocked IP detected ({blocked_ip}). Connection attempt from known malicious address." if blocked_ip else None,
        "simulated":                True,
        "created_at":               ts.isoformat() + "Z",
        "updated_at":               now.isoformat() + "Z",
    }


@blp.route("/simulate-incidents")
class SimulateIncidentsResource(MethodView):
    @jwt_required()
    def post(self):
        try:
            db  = get_db()
            now = datetime.utcnow()

            total_count = random.choices(_COUNT_CHOICES, weights=_COUNT_WEIGHTS, k=1)[0]

            if total_count == 0:
                return jsonify({
                    "success": True,
                    "message": "No new incidents this cycle — environment quiet",
                    "count": 0,
                    "incident_ids": [],
                })

            try:
                last = db["incidents"].find_one(
                    {"incident_id": {"$regex": r"^\d+$"}},
                    sort=[("incident_id", -1)],
                )
                base_id = int(last["incident_id"]) + 1 if last else 10000
            except Exception:
                base_id = 10000

            created    = []
            csv_count  = total_count - 1  # reserve 1 slot for informational incident
            pool       = _load_csv_pool()
            rows       = pool["priority"]
            samples    = random.sample(rows, min(csv_count, len(rows)))

            for i, row in enumerate(samples):
                inc_id   = str(base_id + i).zfill(5)
                incident = _build_incident(row, inc_id, now, i)
                try:
                    db["incidents"].insert_one(incident)
                    created.append(inc_id)
                except Exception:
                    pass

            # Always inject 1 informational incident using the reserved slot.
            # Use a real blocked IP as the source so AI_SIEM_PROXY auto-closes it.
            normal_rows = pool.get("normal", [])
            if normal_rows:
                normal_row  = random.choice(normal_rows)
                info_inc_id = str(base_id + len(samples)).zfill(5)

                # Pick a random blocked IP from threat_intel
                blocked_ip_val = None
                try:
                    blocked_docs = list(db["threat_intel"].find(
                        {"status": "Blocked"},
                        {"ip": 1, "_id": 0}
                    ).limit(50))
                    if blocked_docs:
                        blocked_ip_val = random.choice(blocked_docs)["ip"]
                except Exception:
                    pass

                info_incident = _build_incident(normal_row, info_inc_id, now, len(samples), blocked_ip=blocked_ip_val)
                try:
                    db["incidents"].insert_one(info_incident)
                    created.append(info_inc_id)
                except Exception:
                    pass

            total = len(created)
            return jsonify({
                "success": True,
                "message": f"Generated {total} new incident{'s' if total != 1 else ''}",
                "count": total,
                "incident_ids": created,
            })

        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 500



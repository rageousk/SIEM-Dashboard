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
from ..serialize import serialize_mongo_doc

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
    """Return rows from CSV favouring non-Normal and medium+ severity."""
    pool = {"priority": [], "fallback": []}
    try:
        with open(CSV_PATH, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                label = row.get("label", "Normal")
                sev = row.get("severity", "low").lower()
                if label != "Normal" or sev in ("critical", "high", "medium"):
                    pool["priority"].append(row)
                else:
                    pool["fallback"].append(row)
    except Exception:
        pass
    return pool


def _build_incident(row, incident_id: str, now: datetime, idx: int) -> dict:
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
    if label == "Normal" and severity == "informational":
        severity = "low"

    return {
        "_id":                      f"sim_{incident_id}_{_rand_suffix()}",
        "incident_id":              incident_id,
        "incident_name":            LABEL_NAMES.get(label, f"{label} Incident"),
        "timestamp":                ts.isoformat() + "Z",
        "source_ip":                row.get("source_ip", "192.168.1.100"),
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
        "status":                   "new",
        "assigned_to":              None,
        "simulated":                True,
        "created_at":               ts.isoformat() + "Z",
        "updated_at":               now.isoformat() + "Z",
    }


def _build_blocked_ip_incident(blocked_entry: dict, incident_id: str, now: datetime) -> dict:
    """Closed/informational incident — connection attempt from an analyst-blocked IP."""
    ts = _live_ts(now)
    blocked_ip = blocked_entry.get("ip") or str(blocked_entry.get("_id", "0.0.0.0"))

    actors = [
        {"user": "blakeerik",    "role": "Teller",   "privilege": "Low"},
        {"user": "clarksherri",  "role": "Analyst",  "privilege": "Medium"},
        {"user": "ericfarmer",   "role": "Manager",  "privilege": "High"},
        {"user": "spenceamanda", "role": "IT_Admin", "privilege": "Critical"},
        {"user": "frazierdanny", "role": "Manager",  "privilege": "High"},
    ]
    actor     = random.choice(actors)
    isp_label = blocked_entry.get("isp", "Unknown ISP")
    reason    = blocked_entry.get("blocked_reason", "Known malicious IP — blocked by analyst")

    return {
        "_id":                      f"sim_blk_{incident_id}_{_rand_suffix()}",
        "incident_id":              incident_id,
        "incident_name":            f"Blocked IP Connection Attempt — {blocked_ip}",
        "timestamp":                ts.isoformat() + "Z",
        "source_ip":                blocked_ip,
        "dest_ip":                  f"192.168.1.{random.randint(10, 250)}",
        "user":                     actor["user"],
        "role":                     actor["role"],
        "privilege":                actor["privilege"],
        "failed_login_count_1min":  float(random.randint(1, 8)),
        "bytes_out_sum_10min":      float(random.randint(2000, 80000)),
        "connection_count_1min":    float(random.randint(3, 20)),
        "travel_speed_mph":         0.0,
        "hour_of_day":              ts.hour,
        "is_weekend":               ts.weekday() >= 5,
        "label":                    "Blocked IP Alert",
        "anomaly_prediction":       -1,
        "anomaly_score":            88.0,
        "anomaly_score_raw":        -0.63,
        "risk_score":               float(blocked_entry.get("risk_score") or 85),
        "priority_score":           82.0,
        "severity":                 "informational",
        "flag_brute_force":         1,
        "flag_impossible_travel":   0,
        "flag_data_exfiltration":   0,
        "flag_port_scan":           1,
        "flag_after_hours":         0,
        "threat_flags":             2,
        "status":                   "closed",
        "assigned_to":              "SIEM-AutoBlock",
        "resolution":               "Auto-closed: Connection from blocked IP",
        "resolution_reason":        "Blocked IP",
        "classification":           "Informational — auto-closed by SIEM-AutoBlock proxy",
        "comment": (
            f"Inbound connection from analyst-blocked IP {blocked_ip} "
            f"({isp_label}). Automatically intercepted and closed by SIEM-AutoBlock. "
            f"Block reason: {reason}"
        ),
        "resolved_by":              "SIEM-AutoBlock",
        "resolved_at":              now.isoformat() + "Z",
        "auto_closed_reason":       reason,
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
            csv_count  = total_count - 1
            pool       = _load_csv_pool()
            rows       = pool["priority"] or pool["fallback"]
            samples    = random.sample(rows, min(csv_count, len(rows)))

            for i, row in enumerate(samples):
                inc_id   = str(base_id + i).zfill(5)
                incident = _build_incident(row, inc_id, now, i)
                try:
                    db["incidents"].insert_one(incident)
                    created.append(inc_id)
                except Exception:
                    pass

            blocked_entry = db["threat_intel"].find_one({
                "status": "Blocked",
                "blocked_by": {"$exists": True, "$nin": ["SIEM-AutoBlock", None, ""]},
            })
            if not blocked_entry:
                blocked_entry = db["threat_intel"].find_one({"status": "Blocked"})

            if blocked_entry:
                blk_id       = str(base_id + len(samples)).zfill(5)
                blk_incident = _build_blocked_ip_incident(blocked_entry, blk_id, now)
                try:
                    db["incidents"].insert_one(blk_incident)
                    created.append(blk_id)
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



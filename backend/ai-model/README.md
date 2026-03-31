# AI SIEM Model - Backend Integration

Machine learning model for detecting security anomalies in bank network logs.

---

## What's Here

```
backend/ai-model/
├── data/
│   ├── anomaly_scores.csv       ← 6,050 pre-scored incidents → MongoDB
│   └── ip_reputation_db.json    ← 5,606 IPs with threat intel → MongoDB
├── model/
│   ├── isolation_forest_model.pkl  ← Trained AI model (read-only)
│   └── feature_scaler.pkl          ← Feature scaling (read-only)
├── scoring_service.py           ← Python Flask API for real-time scoring
├── fakeLogGenerator.js          ← Generates fake attack logs
├── simulateAttackRoute.js       ← (removed) Express integration for "Simulate Attack"
├── BACKEND_INSTRUCTIONS.md      ← Detailed setup guide
└── requirements.txt             ← Python dependencies
```

---

## Quick Start

### Phase 1: Static Dashboard (Show Historical Incidents)

```bash
# 1. Import incidents to MongoDB
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv

# 2. Run post-import script (see BACKEND_INSTRUCTIONS.md)

# 3. Build API endpoints to serve data to frontend
```

### Phase 2: Live Simulation ("Simulate Attack" Button)

```bash
# 1. Install Python deps
pip install flask flask-cors joblib numpy

# 2. Start scoring service (keep running in separate terminal)
python scoring_service.py

# 3. Flask simulation endpoint
#    - The Express-based simulate route was removed.
#    - If you still want /api/simulate-attack, add a Flask implementation in `backend/app.py`.

# 4. Test it!
# Health check: GET http://localhost:5001/health
# Simulate: POST http://localhost:3000/api/simulate-attack {"type": "brute_force"}
```

---

## What the AI Model Detects

| Attack Type | Detection Rule | MITRE Technique |
|-------------|----------------|-----------------|
| Brute Force | 20+ failed logins/min | T1110 |
| Port Scan | 50+ connections/min | T1046 |
| Data Exfiltration | 100MB+ outbound | T1041 |
| Impossible Travel | Speed > 500 mph | T1078 |
| Beaconing | Regular intervals to same IP | T1071 |
| After Hours | 11PM - 5AM activity | T1078.001 |

---

## Score Fields (Already in CSV)

| Field | Range | Meaning |
|-------|-------|---------|
| `anomaly_prediction` | -1 or 1 | -1 = Anomaly, 1 = Normal |
| `anomaly_score` | 0-100 | Lower = more suspicious (raw model output) |
| `risk_score` | 0-100 | **Higher = more risky** (use this for display) |
| `priority_score` | 0-100 | Higher = investigate first |
| `severity` | string | critical / high / medium / low / informational |

**To show only anomalies:** Filter where `anomaly_prediction = -1` (847 records)

---

## Data Stats

| Dataset | Records | Notes |
|---------|---------|-------|
| anomaly_scores.csv | 6,050 | 847 anomalies (14%) |
| ip_reputation_db.json | 5,606 | All IPs in CSV have threat intel |

**Anomaly Severity Distribution:**
- Critical: 88
- High: 403
- Medium: 356

---

## Need More Details?

Read **BACKEND_INSTRUCTIONS.md** for:
- Complete MongoDB schema
- Post-import scripts
- API endpoint examples
- Simulate Attack integration code

---

*Senior Project - Rowan University - 2026*

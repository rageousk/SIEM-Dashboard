# SIEM Anomaly Detection

Machine learning model for detecting security anomalies in network logs. Built for a banking environment simulation.

## Overview

Uses Isolation Forest to detect these threat types:
- **Brute Force** - Multiple failed login attempts
- **Port Scan** - Network reconnaissance activity
- **Beaconing** - Command & Control communication patterns
- **Impossible Travel** - Geographically impossible login locations
- **Data Exfiltration** - Unusual large data transfers
- **After Hours** - Suspicious off-hours activity

## Folder Structure

```
backend/ai-model/
├── data/                        ← BACKEND: Import these to MongoDB
│   ├── anomaly_scores.csv       # 6,050 scored incidents
│   └── ip_reputation_db.json    # 5,606 IP threat records
├── model/                       ← BACKEND: For real-time scoring (optional)
│   ├── isolation_forest_model.pkl
│   └── feature_scaler.pkl
├── scripts/                     ← ML pipeline (reference only)
│   ├── generate_siem_data.py
│   ├── preprocess_siem_data.py
│   ├── train_isolation_forest.py
│   ├── test_model.py
│   └── quick_test.py
├── README.md
├── requirements.txt
└── model_evaluation_report.txt
```

---

## Backend Team Start Here

### Files You Need

| File | Location | Import To |
|------|----------|-----------|
| `anomaly_scores.csv` | `data/` | MongoDB `incidents` collection |
| `ip_reputation_db.json` | `data/` | MongoDB `threat_intel` collection |
| `isolation_forest_model.pkl` | `model/` | Backend service (optional) |
| `feature_scaler.pkl` | `model/` | Backend service (optional) |

### MongoDB Import

```bash
# Import incidents (from data/ folder)
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv

# Import threat intel (from data/ folder)
mongoimport --db siem_Dashboard --collection threat_intel --file data/ip_reputation_db.json --jsonArray
```

### After Import - Add Computed Fields

When importing `incidents`, your backend should add:
- MITRE ATT&CK fields (lookup from `label` field)
- `severity` (compute using `anomaly_score` + `threat_flags`)
- Workflow fields: `status: "new"`, `assigned_to: null`, `notes: []`, etc.

---

## ML Pipeline (Reference)

### Setup
```bash
cd scripts/
pip install -r ../requirements.txt
```

### Regenerate Data (Optional)
```bash
python generate_siem_data.py
python preprocess_siem_data.py
python train_isolation_forest.py
python test_model.py
```

### Quick Test
```bash
python quick_test.py
```

## Model Info

- **Algorithm**: Isolation Forest (scikit-learn)
- **Contamination**: 15%
- **Features**: 6 numerical features
  - `failed_login_count_1min`
  - `bytes_out_sum_10min`
  - `connection_count_1min`
  - `travel_speed_mph`
  - `hour_of_day`
  - `is_weekend`

### Scoring Interpretation
- `anomaly_prediction`: -1 = Anomaly, 1 = Normal
- `anomaly_score`: 0-100 scale (LOWER = MORE SUSPICIOUS)
- `anomaly_score_raw`: Raw Isolation Forest decision function output

## Data Stats

**anomaly_scores.csv**:
- Total Records: 6,050
- Anomalies Detected: 847 (14%)
- Attack Distribution:
  - Brute Force: 320
  - Port Scan: 120
  - Impossible Travel: 119
  - Data Exfiltration: 110
  - After Hours: 87
  - Beaconing: 80

**ip_reputation_db.json**:
- Total IPs: 5,606
- Includes: location, ISP, risk_score, threat_type, MITRE ATT&CK mapping

## Data Details

### incidents Collection
Use `anomaly_prediction === -1` to filter anomalies. Display `anomaly_score` (0-100, lower = more suspicious).

### threat_intel Collection
Use IP address as `_id` for fast lookups.

## MITRE ATT&CK Mapping

| Attack Type | Technique ID | Tactic |
|-------------|--------------|--------|
| Brute Force | T1110 | Credential Access |
| Port Scan | T1046 | Discovery |
| Beaconing | T1071 | Command and Control |
| Impossible Travel | T1078 | Initial Access |
| Data Exfiltration | T1041 | Exfiltration |
| After Hours | T1078.001 | Persistence |

## Requirements

- Python 3.8+
- scikit-learn
- pandas
- numpy

## License

Senior Project - Rowan University - 2026

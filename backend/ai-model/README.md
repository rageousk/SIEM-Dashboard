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

## Files

```
generate_siem_data.py        # Generate synthetic logs
preprocess_siem_data.py      # Feature engineering
train_isolation_forest.py    # Train the model
test_model.py                # Interactive testing
quick_test.py                # Quick verification
requirements.txt             # Dependencies
model_evaluation_report.txt  # Performance metrics

isolation_forest_model.pkl   # Trained model
feature_scaler.pkl           # Input scaler
ip_reputation_db.json        # Threat intel (5,606 IPs)
anomaly_scores.csv           # Scored incidents (6,050 records)
```

## For Backend

| File | Import To | Purpose |
|------|-----------|---------|
| `anomaly_scores.csv` | MongoDB `incidents` collection | Pre-scored security incidents |
| `ip_reputation_db.json` | MongoDB `threat_intel` collection | IP threat intelligence lookup |
| `isolation_forest_model.pkl` | Backend service | Real-time scoring (if needed) |
| `feature_scaler.pkl` | Backend service | Scale features before scoring |

## Setup

### Installation
```bash
pip install -r requirements.txt
```

### Run Pipeline (Optional)
```bash
# Step 1: Generate synthetic logs
python generate_siem_data.py

# Step 2: Feature engineering & threat intel
python preprocess_siem_data.py

# Step 3: Train model
python train_isolation_forest.py

# Step 4: Score logs
python test_model.py
```

### Verify Model
```bash
python quick_test.py
```

Expected output:
```
Scenario             Result     Score
------------------------------------------------------------
Normal Traffic       NORMAL     -0.4706
Brute Force          ANOMALY    -0.6819
Impossible Travel    ANOMALY    -0.4961
Data Exfil 250MB     ANOMALY    -0.6257
Port Scan            ANOMALY    -0.6073
After Hours 3AM      ANOMALY    -0.5971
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

## MongoDB Import

### incidents
```bash
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file anomaly_scores.csv
```

After import, add computed fields:
- MITRE ATT&CK fields (lookup from `label`)
- `severity` (compute from `anomaly_score` + `threat_flags`)
- Workflow fields (`status: "new"`, `assigned_to: null`, etc.)

### threat_intel
```bash
mongoimport --db siem_Dashboard --collection threat_intel --file ip_reputation_db.json --jsonArray
```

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

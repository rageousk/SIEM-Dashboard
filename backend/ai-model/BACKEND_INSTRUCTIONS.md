# Backend Integration Guide - AI SIEM Model

## GitHub Location
```
backend/ai-model/
├── data/
│   ├── anomaly_scores.csv      # → Import to incidents collection
│   └── ip_reputation_db.json   # → Import to threat_intel collection
├── model/
│   ├── isolation_forest_model.pkl   # Trained AI model (optional for real-time)
│   └── feature_scaler.pkl           # Scales input before scoring (optional)
├── scripts/
│   ├── generate_siem_data.py        # Reference only
│   ├── preprocess_siem_data.py      # Reference only
│   ├── train_isolation_forest.py    # Reference only
│   ├── test_model.py                # Reference only
│   └── quick_test.py                # Reference only
└── README.md
```

---

## FILES YOU NEED

| File | Location | Import To | Required |
|------|----------|-----------|----------|
| `anomaly_scores.csv` | `data/` | MongoDB `incidents` | ✅ YES |
| `ip_reputation_db.json` | `data/` | MongoDB `threat_intel` | ✅ YES |
| `isolation_forest_model.pkl` | `model/` | Backend service | ⚠️ Only if real-time scoring |
| `feature_scaler.pkl` | `model/` | Backend service | ⚠️ Only if real-time scoring |
| `scripts/*.py` | `scripts/` | N/A | ❌ Reference only |

---

## MONGODB SETUP

**Database name:** `siem_Dashboard`

### Quick Import Commands

```bash
# Import incidents (from CSV)
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv

# Import threat_intel (from JSON - needs transformation, see below)
# The JSON is keyed by IP, so you'll need to convert it to array format first
```

---

## Collection 1: incidents

### What's IN the CSV (24 columns)

The CSV already contains these fields - import directly:

```javascript
{
  // IDENTITY - WHO/WHAT/WHEN (6 fields)
  timestamp:              String,   // "2026-02-06T20:54:11.846000" - convert to Date
  source_ip:              String,   // e.g., "192.168.1.199"
  dest_ip:                String,   // e.g., "81.189.236.130"
  user:                   String,   // e.g., "blakeerik"
  role:                   String,   // "IT_Admin" | "Manager" | "Teller" | "Analyst"
  privilege:              String,   // "Critical" | "High" | "Medium" | "Low" | "None"

  // COMPUTED FEATURES - DETECTION METRICS (6 fields)
  failed_login_count_1min: Number,  // ≥20 = Brute Force
  bytes_out_sum_10min:     Number,  // >100,000,000 = Data Exfil
  connection_count_1min:   Number,  // >5 = Port Scan
  travel_speed_mph:        Number,  // >500 = Impossible Travel
  hour_of_day:             Number,  // 0-23
  is_weekend:              Boolean, // true/false (imported as "True"/"False" strings)

  // AI MODEL OUTPUT - SCORES (3 fields)
  anomaly_prediction:      Number,  // -1 = Anomaly, 1 = Normal
  anomaly_score:           Number,  // 0-100 (LOWER = MORE SUSPICIOUS)
  anomaly_score_raw:       Number,  // Raw Isolation Forest score (negative = more anomalous)

  // THREAT FLAGS - RULE-BASED DETECTIONS (6 fields)
  flag_brute_force:        Boolean, // true/false
  flag_impossible_travel:  Boolean,
  flag_data_exfiltration:  Boolean,
  flag_port_scan:          Boolean,
  flag_after_hours:        Boolean,
  threat_flags:            Number,  // Count of true flags (0-5)

  // CLASSIFICATION (1 field)
  label:                   String,  // Attack type:
                                    // "Normal", "Brute Force", "Port Scan",
                                    // "Beaconing", "Impossible Travel",
                                    // "Data Exfiltration", "After Hours"

  // INTERNAL USE (2 fields - can drop these)
  ground_truth:            Number,  // For model evaluation only
  prediction_binary:       Number   // For model evaluation only
}
```

### What Backend ADDS (14 fields)

After import, compute/add these fields:

```javascript
{
  // AUTO-GENERATED
  _id:                    ObjectId,  // MongoDB auto-generates

  // MITRE ATT&CK - Compute from 'label' field (4 fields)
  mitre_technique_id:     String,    // e.g., "T1110"
  mitre_technique_name:   String,    // e.g., "Brute Force"
  mitre_tactic:           String,    // e.g., "Credential Access"
  mitre_reference_url:    String,    // e.g., "https://attack.mitre.org/techniques/T1110/"

  // SEVERITY - Compute from anomaly_score + threat_flags (1 field)
  severity:               String,    // "critical" | "high" | "medium" | "low"

  // SOC WORKFLOW - Initialize with defaults (8 fields)
  status:                 String,    // Initialize: "new"
  assigned_to:            String,    // Initialize: null
  resolution:             String,    // Initialize: null
  resolution_reason:      String,    // Initialize: null
  blocked_ip:             String,    // Initialize: null
  notes:                  Array,     // Initialize: []
  created_at:             Date,      // Set to import timestamp
  updated_at:             Date,      // Set to import timestamp
  resolved_at:            Date,      // Initialize: null
  resolved_by:            String     // Initialize: null
}
```

### Post-Import Script (Run After mongoimport)

```javascript
// MongoDB shell or Node.js script

// 1. Convert timestamp strings to Date objects
db.incidents.updateMany({}, [
  { $set: { timestamp: { $dateFromString: { dateString: "$timestamp" } } } }
]);

// 2. Convert boolean strings to actual booleans
db.incidents.updateMany({}, [
  { $set: { 
    is_weekend: { $eq: ["$is_weekend", "True"] },
    flag_brute_force: { $eq: ["$flag_brute_force", "True"] },
    flag_impossible_travel: { $eq: ["$flag_impossible_travel", "True"] },
    flag_data_exfiltration: { $eq: ["$flag_data_exfiltration", "True"] },
    flag_port_scan: { $eq: ["$flag_port_scan", "True"] },
    flag_after_hours: { $eq: ["$flag_after_hours", "True"] }
  }}
]);

// 3. Add MITRE ATT&CK fields based on label
const MITRE_MAPPING = {
  "Brute Force": {
    technique_id: "T1110",
    technique_name: "Brute Force",
    tactic: "Credential Access",
    reference_url: "https://attack.mitre.org/techniques/T1110/"
  },
  "Port Scan": {
    technique_id: "T1046",
    technique_name: "Network Service Discovery",
    tactic: "Discovery",
    reference_url: "https://attack.mitre.org/techniques/T1046/"
  },
  "Beaconing": {
    technique_id: "T1071",
    technique_name: "Application Layer Protocol",
    tactic: "Command and Control",
    reference_url: "https://attack.mitre.org/techniques/T1071/"
  },
  "Impossible Travel": {
    technique_id: "T1078",
    technique_name: "Valid Accounts",
    tactic: "Initial Access",
    reference_url: "https://attack.mitre.org/techniques/T1078/"
  },
  "Data Exfiltration": {
    technique_id: "T1041",
    technique_name: "Exfiltration Over C2 Channel",
    tactic: "Exfiltration",
    reference_url: "https://attack.mitre.org/techniques/T1041/"
  },
  "After Hours": {
    technique_id: "T1078.001",
    technique_name: "Valid Accounts: Default Accounts",
    tactic: "Persistence",
    reference_url: "https://attack.mitre.org/techniques/T1078/001/"
  }
};

// Apply MITRE mapping
Object.entries(MITRE_MAPPING).forEach(([label, mitre]) => {
  db.incidents.updateMany(
    { label: label },
    { $set: {
      mitre_technique_id: mitre.technique_id,
      mitre_technique_name: mitre.technique_name,
      mitre_tactic: mitre.tactic,
      mitre_reference_url: mitre.reference_url
    }}
  );
});

// Set null for Normal
db.incidents.updateMany(
  { label: "Normal" },
  { $set: {
    mitre_technique_id: null,
    mitre_technique_name: null,
    mitre_tactic: null,
    mitre_reference_url: null
  }}
);

// 4. Calculate severity
db.incidents.updateMany({}, [
  { $set: {
    severity: {
      $switch: {
        branches: [
          { case: { $or: [
            { $lt: ["$anomaly_score", 25] },
            { $gte: ["$threat_flags", 3] },
            { $eq: ["$label", "Beaconing"] }
          ]}, then: "critical" },
          { case: { $or: [
            { $lt: ["$anomaly_score", 50] },
            { $gte: ["$threat_flags", 2] }
          ]}, then: "high" },
          { case: { $or: [
            { $lt: ["$anomaly_score", 70] },
            { $gte: ["$threat_flags", 1] }
          ]}, then: "medium" }
        ],
        default: "low"
      }
    }
  }}
]);

// 5. Initialize workflow fields
db.incidents.updateMany({}, {
  $set: {
    status: "new",
    assigned_to: null,
    resolution: null,
    resolution_reason: null,
    blocked_ip: null,
    notes: [],
    created_at: new Date(),
    updated_at: new Date(),
    resolved_at: null,
    resolved_by: null
  }
});

// 6. Create indexes
db.incidents.createIndex({ timestamp: -1 });
db.incidents.createIndex({ source_ip: 1 });
db.incidents.createIndex({ user: 1 });
db.incidents.createIndex({ anomaly_prediction: 1 });
db.incidents.createIndex({ severity: 1 });
db.incidents.createIndex({ status: 1 });
db.incidents.createIndex({ label: 1 });

// 7. Drop internal columns (optional)
db.incidents.updateMany({}, { $unset: { ground_truth: "", prediction_binary: "" } });
```

---

## Collection 2: threat_intel

### What's IN the JSON (15 fields)

The JSON is structured as `{ "ip_address": { data }, ... }`. Transform to array before import.

```javascript
{
  ip:                     String,   // e.g., "81.189.236.130"
  location: {
    city:                 String,   // e.g., "Moscow"
    country:              String,   // e.g., "Russia"
    latitude:             Number,   // e.g., 55.7558
    longitude:            Number    // e.g., 37.6173
  },
  isp:                    String,   // e.g., "DarkNet Hosting"
  risk_score:             Number,   // 0-100 (HIGHER = MORE RISKY)
  threat_type:            String,   // e.g., "Credential Attack", "Legitimate"
  description:            String,   // Human-readable
  category:               String,   // e.g., "Brute Force", "Normal External"
  mitre_attack:           Object,   // null for legitimate IPs, or:
                                    // { technique_id, technique_name, tactic, reference_url }
  last_seen:              String,   // Convert to Date
  is_internal:            Boolean,  // true for 192.168.x.x, 10.x.x.x
  status:                 String    // "Active"
}
```

### What Backend ADDS (6 fields)

```javascript
{
  _id:                    String,   // Set to IP address for fast lookups
  blocked_at:             Date,     // Initialize: null
  blocked_by:             String,   // Initialize: null
  blocked_reason:         String,   // Initialize: null
  whitelisted_at:         Date,     // Initialize: null
  whitelisted_by:         String,   // Initialize: null
  whitelisted_reason:     String    // Initialize: null
}
```

### Import Script (Node.js)

```javascript
const fs = require('fs');
const { MongoClient } = require('mongodb');

async function importThreatIntel() {
  const client = await MongoClient.connect('mongodb://localhost:27017');
  const db = client.db('siem_Dashboard');
  
  // Read JSON file
  const data = JSON.parse(fs.readFileSync('data/ip_reputation_db.json'));
  
  // Transform to array with _id = ip
  const documents = Object.entries(data).map(([ip, info]) => ({
    _id: ip,
    ...info,
    last_seen: new Date(info.last_seen),
    // Add workflow fields
    blocked_at: null,
    blocked_by: null,
    blocked_reason: null,
    whitelisted_at: null,
    whitelisted_by: null,
    whitelisted_reason: null
  }));
  
  // Insert
  await db.collection('threat_intel').insertMany(documents);
  
  // Create index on risk_score for sorting
  await db.collection('threat_intel').createIndex({ risk_score: -1 });
  
  console.log(`Imported ${documents.length} IPs`);
  client.close();
}

importThreatIntel();
```

---

## API ENDPOINTS

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/incidents` | List incidents with filters & pagination |
| GET | `/api/incidents/:id` | Get single incident details |
| PUT | `/api/incidents/:id/status` | Update status (new → investigating) |
| PUT | `/api/incidents/:id/close` | Close as true/false positive |
| GET | `/api/threat/:ip` | Lookup IP in threat_intel |
| PUT | `/api/threat/:ip/block` | Block an IP |
| GET | `/api/stats/dashboard` | Summary stats for dashboard |

---

## API RESPONSE EXAMPLES

### GET /api/incidents

Query params: `?status=new&severity=critical&page=1&limit=20`

```json
{
  "success": true,
  "data": {
    "incidents": [
      {
        "_id": "65c1a2b3d4e5f6789012345",
        "timestamp": "2026-02-06T20:54:11.846Z",
        "source_ip": "192.168.1.33",
        "dest_ip": "81.189.236.130",
        "user": "ericfarmer",
        "role": "Teller",
        "privilege": "Low",
        "label": "Brute Force",
        "anomaly_score": 23.5,
        "severity": "critical",
        "status": "new",
        "threat_flags": 2,
        "mitre_tactic": "Credential Access"
      }
    ],
    "pagination": {
      "total": 847,
      "page": 1,
      "limit": 20,
      "pages": 43
    }
  }
}
```

### GET /api/incidents/:id

```json
{
  "success": true,
  "data": {
    "_id": "65c1a2b3d4e5f6789012345",
    "timestamp": "2026-02-06T20:54:11.846Z",
    "source_ip": "192.168.1.33",
    "dest_ip": "81.189.236.130",
    "user": "ericfarmer",
    "role": "Teller",
    "privilege": "Low",
    "failed_login_count_1min": 25,
    "bytes_out_sum_10min": 500,
    "connection_count_1min": 25,
    "travel_speed_mph": 0,
    "hour_of_day": 3,
    "is_weekend": false,
    "anomaly_prediction": -1,
    "anomaly_score": 23.5,
    "anomaly_score_raw": -0.6819,
    "flag_brute_force": true,
    "flag_impossible_travel": false,
    "flag_data_exfiltration": false,
    "flag_port_scan": true,
    "flag_after_hours": true,
    "threat_flags": 3,
    "label": "Brute Force",
    "mitre_technique_id": "T1110",
    "mitre_technique_name": "Brute Force",
    "mitre_tactic": "Credential Access",
    "mitre_reference_url": "https://attack.mitre.org/techniques/T1110/",
    "severity": "critical",
    "status": "new",
    "assigned_to": null,
    "resolution": null,
    "resolution_reason": null,
    "blocked_ip": null,
    "notes": [],
    "created_at": "2026-02-06T20:54:11.846Z",
    "updated_at": "2026-02-06T20:54:11.846Z",
    "resolved_at": null,
    "resolved_by": null
  }
}
```

### GET /api/stats/dashboard

```json
{
  "success": true,
  "data": {
    "total_incidents": 847,
    "by_severity": {
      "critical": 45,
      "high": 120,
      "medium": 350,
      "low": 332
    },
    "by_status": {
      "new": 500,
      "investigating": 50,
      "true_positive": 200,
      "false_positive": 97
    },
    "by_attack_type": {
      "Brute Force": 320,
      "Impossible Travel": 119,
      "Port Scan": 120,
      "Data Exfiltration": 110,
      "Beaconing": 80,
      "After Hours": 87,
      "Normal": 11
    },
    "blocked_ips_count": 15,
    "recent_24h": 156
  }
}
```

### GET /api/threat/:ip

```json
{
  "success": true,
  "data": {
    "_id": "81.189.236.130",
    "ip": "81.189.236.130",
    "location": {
      "city": "Moscow",
      "country": "Russia",
      "latitude": 55.7558,
      "longitude": 37.6173
    },
    "isp": "DarkNet Hosting",
    "risk_score": 90,
    "threat_type": "Credential Attack",
    "description": "IP associated with automated password guessing attacks",
    "category": "Brute Force",
    "mitre_attack": {
      "technique_id": "T1110",
      "technique_name": "Brute Force",
      "tactic": "Credential Access",
      "reference_url": "https://attack.mitre.org/techniques/T1110/"
    },
    "last_seen": "2026-02-09T20:43:24.552Z",
    "is_internal": false,
    "status": "Active",
    "blocked_at": null,
    "blocked_by": null,
    "blocked_reason": null,
    "whitelisted_at": null,
    "whitelisted_by": null,
    "whitelisted_reason": null
  }
}
```

---

## API REQUEST EXAMPLES

### PUT /api/incidents/:id/status

```json
// Request
{
  "status": "investigating",
  "assigned_to": "analyst_john"
}

// Response
{
  "success": true,
  "message": "Incident status updated",
  "data": {
    "_id": "65c1a2b3d4e5f6789012345",
    "status": "investigating",
    "assigned_to": "analyst_john",
    "updated_at": "2026-02-10T14:30:00.000Z"
  }
}
```

### PUT /api/incidents/:id/close

```json
// Request
{
  "status": "true_positive",
  "resolution": "blocked",
  "resolution_reason": "Confirmed brute force attack from external IP",
  "blocked_ip": "81.189.236.130",
  "resolved_by": "analyst_john"
}

// Response
{
  "success": true,
  "message": "Incident closed and IP blocked",
  "data": {
    "_id": "65c1a2b3d4e5f6789012345",
    "status": "true_positive",
    "resolution": "blocked",
    "blocked_ip": "81.189.236.130",
    "resolved_at": "2026-02-10T14:35:00.000Z",
    "resolved_by": "analyst_john"
  }
}
```

### PUT /api/threat/:ip/block

```json
// Request
{
  "blocked_by": "analyst_john",
  "blocked_reason": "Incident #65c1a2b3d4e5f6789012345 - Brute Force"
}

// Response
{
  "success": true,
  "message": "IP blocked successfully",
  "data": {
    "ip": "81.189.236.130",
    "status": "Blocked",
    "blocked_at": "2026-02-10T14:35:00.000Z",
    "blocked_by": "analyst_john"
  }
}
```

---

## HELPER CODE

### Severity Calculation (Node.js)

```javascript
function calculateSeverity(anomaly_score, threat_flags, label) {
  if (anomaly_score < 25 || threat_flags >= 3 || label === "Beaconing") {
    return "critical";
  }
  if (anomaly_score < 50 || threat_flags >= 2) {
    return "high";
  }
  if (anomaly_score < 70 || threat_flags >= 1) {
    return "medium";
  }
  return "low";
}
```

### MITRE Mapping (Node.js)

```javascript
const MITRE_MAPPING = {
  "Brute Force": {
    technique_id: "T1110",
    technique_name: "Brute Force",
    tactic: "Credential Access",
    reference_url: "https://attack.mitre.org/techniques/T1110/"
  },
  "Port Scan": {
    technique_id: "T1046",
    technique_name: "Network Service Discovery",
    tactic: "Discovery",
    reference_url: "https://attack.mitre.org/techniques/T1046/"
  },
  "Beaconing": {
    technique_id: "T1071",
    technique_name: "Application Layer Protocol",
    tactic: "Command and Control",
    reference_url: "https://attack.mitre.org/techniques/T1071/"
  },
  "Impossible Travel": {
    technique_id: "T1078",
    technique_name: "Valid Accounts",
    tactic: "Initial Access",
    reference_url: "https://attack.mitre.org/techniques/T1078/"
  },
  "Data Exfiltration": {
    technique_id: "T1041",
    technique_name: "Exfiltration Over C2 Channel",
    tactic: "Exfiltration",
    reference_url: "https://attack.mitre.org/techniques/T1041/"
  },
  "After Hours": {
    technique_id: "T1078.001",
    technique_name: "Valid Accounts: Default Accounts",
    tactic: "Persistence",
    reference_url: "https://attack.mitre.org/techniques/T1078/001/"
  },
  "Normal": null
};

function getMitreMapping(label) {
  return MITRE_MAPPING[label] || null;
}
```

---

## DATA STATS

**anomaly_scores.csv:**
- Total Records: 6,050
- Anomalies (prediction = -1): 847 (14%)
- Attack Distribution:
  - Brute Force: 320
  - Port Scan: 120
  - Impossible Travel: 119
  - Data Exfiltration: 110
  - After Hours: 87
  - Beaconing: 80
  - Normal: 5,214

**ip_reputation_db.json:**
- Total IPs: 5,606
- All IPs in CSV have matching entries in JSON

---

## QUICK CHECKLIST FOR BACKEND

- [ ] Clone repo: `git clone https://github.com/nebuliumhd/Cyberpunks.git`
- [ ] Navigate to: `cd backend/ai-model`
- [ ] Create database: `use siem_Dashboard`
- [ ] Import incidents CSV
- [ ] Run post-import script (convert types, add MITRE, calculate severity, init workflow)
- [ ] Import threat_intel JSON (transform to array, add _id = ip)
- [ ] Create indexes
- [ ] Build API endpoints
- [ ] Test with sample queries

---

## CONTACT

Questions? Reach out to the AI/ML team.

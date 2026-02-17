# Backend Integration Guide

Hey team! Here's everything you need to get the AI model working with the dashboard. I've tried to keep this as straightforward as possible.

---

## What's in the Folder

```
backend/ai-model/
├── data/
│   ├── anomaly_scores.csv      ← Import this to MongoDB (incidents)
│   └── ip_reputation_db.json   ← Import this to MongoDB (threat_intel)
├── model/
│   ├── isolation_forest_model.pkl   ← Need this for scoring NEW logs
│   └── feature_scaler.pkl           ← Need this for scoring NEW logs
├── scripts/                         ← Just reference code, don't need to run
└── README.md
```

---

## Quick Start (Static Dashboard)

If you just want to display the pre-scored incidents:

**Step 1: Import the data**
```bash
# incidents collection
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv

# threat_intel collection (need to transform first - see below)
```

**Step 2: Run the post-import script** (converts types, adds computed fields)

That's it! You'll have 6,050 incidents and 5,606 IPs ready to display.

---

## Why We Need the Pickle Files

Here's the thing - the CSV already has all the logs scored. The AI model analyzed those 6,050 logs and assigned anomaly scores. So for a basic demo, you don't technically need the model files.

**BUT** - if you want a **live SIEM** that can:
- Accept new logs from actual systems
- Score them in real-time
- Show fresh incidents on the dashboard

Then you absolutely need both pickle files. Here's how it works:

```
New Log → Extract Features → Scale with feature_scaler.pkl → Score with isolation_forest_model.pkl → Save to MongoDB
```

### Real-Time Scoring Endpoint

If you want to build this, here's a simple Python service:

```python
# scoring_service.py
from flask import Flask, request, jsonify
import joblib
import numpy as np

app = Flask(__name__)

# Load model and scaler once at startup
model = joblib.load('model/isolation_forest_model.pkl')
scaler = joblib.load('model/feature_scaler.pkl')

@app.route('/score', methods=['POST'])
def score_log():
    data = request.json
    
    # Extract the 6 features the model expects
    features = np.array([[
        data['failed_login_count_1min'],
        data['bytes_out_sum_10min'],
        data['connection_count_1min'],
        data['travel_speed_mph'],
        data['hour_of_day'],
        1 if data['is_weekend'] else 0
    ]])
    
    # Scale and predict
    scaled = scaler.transform(features)
    prediction = model.predict(scaled)[0]  # -1 = anomaly, 1 = normal
    score_raw = model.decision_function(scaled)[0]
    
    # Convert to 0-100 scale (lower = more suspicious)
    score = int((score_raw + 0.5) * 100)
    score = max(0, min(100, score))
    
    return jsonify({
        'anomaly_prediction': int(prediction),
        'anomaly_score': score,
        'anomaly_score_raw': float(score_raw)
    })

if __name__ == '__main__':
    app.run(port=5001)
```

Your Node.js backend can call this service whenever a new log comes in.

---

## Database Setup

**Database:** `siem_Dashboard`

### Collection: incidents

What's already in the CSV (24 columns):
- Identity: timestamp, source_ip, dest_ip, user, role, privilege
- Features: failed_login_count_1min, bytes_out_sum_10min, connection_count_1min, travel_speed_mph, hour_of_day, is_weekend
- AI Scores: anomaly_prediction (-1=bad, 1=good), anomaly_score (0-100, lower=worse), anomaly_score_raw
- Threat Flags: flag_brute_force, flag_impossible_travel, flag_data_exfiltration, flag_port_scan, flag_after_hours, threat_flags (count)
- Label: "Brute Force", "Port Scan", "Beaconing", "Impossible Travel", "Data Exfiltration", "After Hours", "Normal"

What you need to ADD after import:
- MITRE fields (compute from label)
- severity (compute from anomaly_score + threat_flags)
- Workflow fields (status, assigned_to, resolution, notes, etc.)

### Collection: threat_intel

The JSON file has IP details - location, ISP, risk_score, threat_type, etc. Use IP address as `_id` for fast lookups.

---

## Post-Import Script

Run this after importing the CSV:

```javascript
// Run in MongoDB shell or as a Node.js script

// 1. Convert timestamp strings to Date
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

// 3. Add MITRE mapping based on label
const mitreMap = {
  "Brute Force": { id: "T1110", name: "Brute Force", tactic: "Credential Access" },
  "Port Scan": { id: "T1046", name: "Network Service Discovery", tactic: "Discovery" },
  "Beaconing": { id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control" },
  "Impossible Travel": { id: "T1078", name: "Valid Accounts", tactic: "Initial Access" },
  "Data Exfiltration": { id: "T1041", name: "Exfiltration Over C2 Channel", tactic: "Exfiltration" },
  "After Hours": { id: "T1078.001", name: "Valid Accounts: Default Accounts", tactic: "Persistence" }
};

Object.entries(mitreMap).forEach(([label, mitre]) => {
  db.incidents.updateMany({ label }, { 
    $set: {
      mitre_technique_id: mitre.id,
      mitre_technique_name: mitre.name,
      mitre_tactic: mitre.tactic,
      mitre_reference_url: `https://attack.mitre.org/techniques/${mitre.id.replace('.', '/')}/`
    }
  });
});

// 4. Calculate severity
db.incidents.updateMany({}, [
  { $set: {
    severity: {
      $switch: {
        branches: [
          { case: { $or: [{ $lt: ["$anomaly_score", 25] }, { $gte: ["$threat_flags", 3] }, { $eq: ["$label", "Beaconing"] }] }, then: "critical" },
          { case: { $or: [{ $lt: ["$anomaly_score", 50] }, { $gte: ["$threat_flags", 2] }] }, then: "high" },
          { case: { $or: [{ $lt: ["$anomaly_score", 70] }, { $gte: ["$threat_flags", 1] }] }, then: "medium" }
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
    notes: [],
    created_at: new Date(),
    updated_at: new Date()
  }
});

// 6. Create indexes
db.incidents.createIndex({ timestamp: -1 });
db.incidents.createIndex({ source_ip: 1 });
db.incidents.createIndex({ severity: 1 });
db.incidents.createIndex({ status: 1 });
db.incidents.createIndex({ label: 1 });
```

---

## API Endpoints

| Method | Endpoint | What it does |
|--------|----------|--------------|
| GET | `/api/incidents` | List incidents (with filters: status, severity, label) |
| GET | `/api/incidents/:id` | Get one incident's full details |
| PUT | `/api/incidents/:id/status` | Update status (new → investigating) |
| PUT | `/api/incidents/:id/close` | Close as true/false positive |
| GET | `/api/threat/:ip` | Lookup IP threat info |
| PUT | `/api/threat/:ip/block` | Block an IP |
| GET | `/api/stats/dashboard` | Summary stats for dashboard widgets |

---

## Helper Functions

### Severity Calculation
```javascript
function calculateSeverity(anomaly_score, threat_flags, label) {
  if (anomaly_score < 25 || threat_flags >= 3 || label === "Beaconing") return "critical";
  if (anomaly_score < 50 || threat_flags >= 2) return "high";
  if (anomaly_score < 70 || threat_flags >= 1) return "medium";
  return "low";
}
```

### MITRE Mapping
```javascript
const MITRE_MAPPING = {
  "Brute Force": { technique_id: "T1110", technique_name: "Brute Force", tactic: "Credential Access", reference_url: "https://attack.mitre.org/techniques/T1110/" },
  "Port Scan": { technique_id: "T1046", technique_name: "Network Service Discovery", tactic: "Discovery", reference_url: "https://attack.mitre.org/techniques/T1046/" },
  "Beaconing": { technique_id: "T1071", technique_name: "Application Layer Protocol", tactic: "Command and Control", reference_url: "https://attack.mitre.org/techniques/T1071/" },
  "Impossible Travel": { technique_id: "T1078", technique_name: "Valid Accounts", tactic: "Initial Access", reference_url: "https://attack.mitre.org/techniques/T1078/" },
  "Data Exfiltration": { technique_id: "T1041", technique_name: "Exfiltration Over C2 Channel", tactic: "Exfiltration", reference_url: "https://attack.mitre.org/techniques/T1041/" },
  "After Hours": { technique_id: "T1078.001", technique_name: "Valid Accounts: Default Accounts", tactic: "Persistence", reference_url: "https://attack.mitre.org/techniques/T1078/001/" },
  "Normal": null
};
```

---

## Data Stats

**anomaly_scores.csv:**
- 6,050 total records
- 847 anomalies (14%)
- Brute Force: 320, Port Scan: 120, Impossible Travel: 119, Data Exfil: 110, After Hours: 87, Beaconing: 80

**ip_reputation_db.json:**
- 5,606 IPs with geo/threat data

---

## Future Enhancements

### Docker Setup (Optional)

If you want to containerize everything:

```yaml
# docker-compose.yml
version: '3.8'
services:
  mongodb:
    image: mongo:latest
    ports:
      - "27017:27017"
    volumes:
      - mongo_data:/data/db

  backend:
    build: ./backend
    ports:
      - "3000:3000"
    depends_on:
      - mongodb
    environment:
      - MONGODB_URI=mongodb://mongodb:27017/siem_Dashboard

  scoring-service:
    build: ./ai-model
    ports:
      - "5001:5001"

volumes:
  mongo_data:
```

### Elasticsearch (For Production Scale)

MongoDB works great for our demo (6K records is nothing). But real SIEMs use Elasticsearch because:
- Better full-text search across log messages
- Built-in aggregations for dashboards
- Scales to millions of logs
- Kibana integration out of the box

If we ever need to scale up, we'd migrate from MongoDB to Elasticsearch. For now, MongoDB is simpler and does the job.

---

## NLP Chat Integration (Ollama / Gemini Pro)

We're building a chat feature where analysts can ask questions in plain English like:
- "Show me all brute force attacks from yesterday"
- "Which IPs should I block?"
- "Summarize threats for user john_smith"

### Option 1: Gemini Pro (Easier)

```javascript
// chatController.js
const { GoogleGenerativeAI } = require("@google/generative-ai");

const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

async function handleChatQuery(userMessage, incidentContext) {
  const model = genAI.getGenerativeModel({ model: "gemini-pro" });
  
  const prompt = `You are a SIEM security analyst assistant. Based on the following incident data, answer the user's question.

Incident Context:
${JSON.stringify(incidentContext, null, 2)}

User Question: ${userMessage}

Provide a helpful, security-focused response.`;

  const result = await model.generateContent(prompt);
  return result.response.text();
}
```

### Option 2: Ollama (Local, Free, Privacy-Focused)

```javascript
// chatController.js - using Ollama
const axios = require('axios');

async function handleChatQuery(userMessage, incidentContext) {
  const response = await axios.post('http://localhost:11434/api/generate', {
    model: 'llama3',  // or 'mistral'
    prompt: `You are a SIEM security analyst assistant. Based on the following incident data, answer the user's question.

Incident Context:
${JSON.stringify(incidentContext, null, 2)}

User Question: ${userMessage}

Provide a helpful, security-focused response.`,
    stream: false
  });
  
  return response.data.response;
}
```

**Ollama Setup:**
```bash
# Install Ollama
curl https://ollama.ai/install.sh | sh

# Pull a model (run once)
ollama pull llama3

# Ollama runs on localhost:11434
```

### Which to Choose?

| | Gemini Pro | Ollama |
|-|------------|--------|
| Setup | Just API key | Download 4-8GB model |
| Cost | Free tier: 60 req/min | Free forever |
| Speed | Fast (cloud) | Depends on your GPU |
| Privacy | Data sent to Google | Everything local |
| Quality | Excellent | Good (llama3 is solid) |

For the demo, I'd say go with **Gemini Pro** - it's easier to set up and the responses are great. You can mention Ollama as a "privacy-focused alternative for production" in the presentation.

---

## Quick Checklist

- [ ] Clone repo: `git clone https://github.com/nebuliumhd/Cyberpunks.git`
- [ ] `cd backend/ai-model`
- [ ] Import incidents CSV to MongoDB
- [ ] Run post-import script
- [ ] Import threat_intel JSON
- [ ] Build API endpoints
- [ ] (Optional) Set up real-time scoring service
- [ ] (Optional) Add NLP chat with Gemini/Ollama

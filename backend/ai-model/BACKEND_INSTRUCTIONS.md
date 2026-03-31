# Backend Integration Guide

Hey team! Here's everything you need to get the AI model working with the dashboard. I've tried to keep this as straightforward as possible.

---

## What's in the Folder

```
backend/ai-model/
├── data/
│   ├── anomaly_scores.csv       ← Import to MongoDB (6,050 incidents)
│   └── ip_reputation_db.json    ← Import to MongoDB (5,606 IPs)
├── model/
│   ├── isolation_forest_model.pkl  ← AI model for scoring (read-only)
│   └── feature_scaler.pkl          ← Feature scaling (read-only)
├── scoring_service.py           ← Flask API - START THIS for simulate attack
├── fakeLogGenerator.js          ← Generates fake attack logs
├── simulateAttackRoute.js       ← (removed) Express integration
├── BACKEND_INSTRUCTIONS.md      ← This file
└── requirements.txt             ← pip install -r requirements.txt
```

---

## Quick Start

### Phase 1: Static Dashboard (Historical Data)

```bash
# 1. Import incidents collection
mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv

# 2. Run post-import script (see below - converts types, adds MITRE fields)

# 3. Import threat_intel (see import script below)
```

That's it! You'll have 6,050 incidents and 5,606 IPs ready to display.

**To show only anomalies:** Filter where `anomaly_prediction = -1` (847 records)

### Phase 2: Simulate Attack Feature (Live Demo)

```bash
# 1. Install Python deps
pip install -r requirements.txt

# 2. Start scoring service (keep running in separate terminal)
python scoring_service.py
# → Runs on http://localhost:5001

# 3. Flask simulation endpoint
#    - The Express-based simulate route was removed.
#    - Implement `/api/simulate-attack` in `backend/app.py` if you want the "Simulate Attack" button.

# 4. Test: POST /api/simulate-attack {"type": "brute_force"}
#    → Returns 3-5 new scored incidents!
```

---

## How Simulate Attack Works

When the user clicks "Simulate Attack":

```
1. fakeLogGenerator.js creates 3-5 fake logs (random bank employees, IPs, timestamps)
                    ↓
2. your backend `/api/simulate-attack` endpoint sends them to `scoring_service.py`
                    ↓
3. scoring_service.py scores using pickle files (NO RETRAINING - read-only)
                    ↓
4. Returns: anomaly_prediction, risk_score, priority_score, severity
                    ↓
5. Save to MongoDB and show on dashboard
```

**Important:** The pickle files are NEVER modified. They just score new logs.

---

## Database Setup

**Database:** `siem_Dashboard`

### Collection: incidents

What's already in the CSV (27 columns):
- **Identity:** timestamp, source_ip, dest_ip, user, role, privilege
- **Features:** failed_login_count_1min, bytes_out_sum_10min, connection_count_1min, travel_speed_mph, hour_of_day, is_weekend
- **AI Scores (all pre-calculated!):**
  - `anomaly_prediction`: -1 = Anomaly, 1 = Normal
  - `anomaly_score`: 0-100 (lower = more suspicious, raw model output)
  - `risk_score`: 0-100 (higher = more risky, USE THIS FOR DISPLAY)
  - `priority_score`: 0-100 (higher = investigate first)
  - `severity`: critical / high / medium / low / informational
- **Threat Flags:** flag_brute_force, flag_impossible_travel, flag_data_exfiltration, flag_port_scan, flag_after_hours, threat_flags (count)
- **Label:** "Brute Force", "Port Scan", "Beaconing", "Impossible Travel", "Data Exfiltration", "After Hours", "Normal"

What you need to ADD after import:
- MITRE ATT&CK fields (lookup from label - see script below)
- Workflow fields (status, assigned_to, notes, etc.)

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

// 4. NO NEED TO CALCULATE SEVERITY - Already in CSV!
// (risk_score, priority_score, severity are all pre-computed)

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
db.incidents.createIndex({ priority_score: -1 });  // For sorting by urgency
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

### Score Fields Reference

```javascript
// WHAT'S IN THE CSV:
// anomaly_score    → 0-100 (lower = more suspicious) - raw model output
// risk_score       → 0-100 (higher = more risky) - USE THIS for display!
// priority_score   → 0-100 (higher = investigate first)
// severity         → 'critical' | 'high' | 'medium' | 'low' | 'informational'

// For simulated attacks, scoring_service.py calculates all of these automatically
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
- 6,050 total records (27 columns)
- 847 anomalies (14%) - filter by `anomaly_prediction = -1`
- Anomaly Severity: Critical: 88, High: 403, Medium: 356
- Attack Types: Brute Force: 320, Port Scan: 120, Impossible Travel: 119, Data Exfil: 110, After Hours: 87, Beaconing: 80

**ip_reputation_db.json:**
- 5,606 IPs with geo/threat data
- All IPs in CSV have matching threat intel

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

### Phase 1: Static Dashboard
- [ ] Clone repo: `git clone https://github.com/nebuliumhd/Cyberpunks.git`
- [ ] `cd backend/ai-model`
- [ ] Import incidents CSV: `mongoimport --db siem_Dashboard --collection incidents --type csv --headerline --file data/anomaly_scores.csv`
- [ ] Run post-import script (convert types, add MITRE, add workflow fields)
- [ ] Import threat_intel JSON (see script above)
- [ ] Build API endpoints (GET /incidents, GET /threat/:ip, etc.)

### Phase 2: Simulate Attack
- [ ] `pip install -r requirements.txt`
- [ ] Start scoring service: `python scoring_service.py`
- [ ] Implement a Flask `/api/simulate-attack` endpoint in `backend/app.py` that generates fake logs and calls `scoring_service.py`
- [ ] Test: `POST /api/simulate-attack {"type": "brute_force"}`

### Phase 3: NLP Chat (Optional)
- [ ] Get Gemini API key OR install Ollama
- [ ] Add chat endpoint to backend

# SIEM Dashboard - Cyberpunks

A full-stack Security Information and Event Management (SIEM) dashboard built as a Rowan University CS senior project. It pulls security incidents from MongoDB Atlas, scores them with a trained ML model, includes an AI analyst chat assistant, and supports live incident simulation.

**Team:** Sahil Kamboj · Aabaan · Johnathan  · Basma · Tyler

---

## Features

### Authentication
- OAuth login via **Google** and **Microsoft** (Authlib)
- JWT session tokens with 8-hour expiry
- Allowlist restricted to team Rowan University email accounts
- Auto-redirect to login on session expiry

### Dashboard & Visualizations
- **Stats cards** — total incidents, counts by severity, blocked IPs, incidents in last 24 hours
- **Severity distribution** — pie chart (critical / high / medium / low / informational)
- **Attack types** — bar chart (Brute Force, Impossible Travel, Data Exfiltration, Port Scan, After Hours, Beaconing)
- **Risk score histogram** — distribution across all incidents
- **Hourly activity** — line chart of incident frequency by hour
- **Resolved-by-analyst chart** — who resolved what
- **Top 10 source IPs** chart
- Real-time clock (1-second updates)
- **Dark / Light theme toggle** (persisted in localStorage)

### Incidents Table
- **Sortable** columns (priority, risk, timestamp, severity, …)
- **Time-range filter** — presets: 30m, 1h, 4h, 12h, 24h, 48h, 3d, 7d, All Time, Custom date picker
- **Filterable** by severity, attack type, privilege level
- **Full-text search** across all fields
- **Paginated** — 5 / 10 / 25 / 50 / 100 rows per page
- Columns include: Severity, Priority, Risk Score, Attack Type, Source IP + Location, Role, User, Privilege, Failed Logins, Bytes Out, Connections, Threat Flags

### Incident Management
- **Incident Detail Modal** — full incident data + IP threat intel lookup + Block IP action
- **IP Detail Modal** — dedicated view for a source IP with reputation data
- **Manage Incident Sidebar** — resolve incidents with:
  - Incident name, severity, tags, assignee
  - Classification (True positive, Informational, False positive with sub-categories)
  - Free-text comment

### Threat Intelligence Panel
- Pulls from MongoDB `threat_intel` collection (with `ip_reputation_db.json` fallback)
- Displays: city, country, ISP, risk score, threat types, TOR/VPN/proxy/datacenter flags
- Block / Unblock IPs directly from the panel
- Blocked IPs list modal
- Pagination (7 IPs per page)

### AI Chat (AI_SIEM_PROXY)
- Dedicated **AI Chat page** powered by the [Groq](https://groq.com) API
- Context-aware: backend queries MongoDB for relevant data before calling the LLM
- **Follow-up chip suggestions** generated after each assistant response
- **Quick-prompt suggestions**: Active threats, Last 24h summary, Critical incidents, Analyst workload, Top attacking IPs, Attack breakdown, Unresolved backlog, Blocked IPs
- Rate-limited to prevent abuse

### Live Incident Simulator
- Triggered by the **Refresh** button on the dashboard
- Randomly generates **0, 2, 3, or 4** new incidents per click (weighted 20 / 35 / 30 / 15 %)
- When 2+ incidents are generated, **one is always a blocked-IP connection attempt** auto-closed by `AI_SIEM_PROXY`
- Timestamps set 1–5 minutes before current time for a live feel
- Draws from `anomaly_scores.csv` (priority pool = attack + medium+ rows; normal pool = Normal + low rows)

### ML Scoring Engine
- **Isolation Forest** model trained on security log features
- Risk score = inverted anomaly score (0–100)
- Priority score = weighted formula: Risk (40%) + Privilege (25%) + IP Reputation (20%) + Attack Type (15%)
- Severity thresholds: critical ≥ 75 · high ≥ 50 · medium ≥ 30 · low < 30

### AI_SIEM_PROXY Auto-Close
- On backend startup: auto-closes all `Normal`-label incidents and assigns them to `AI_SIEM_PROXY`
- Normalises legacy `SIEM-Proxy` assignments to `AI_SIEM_PROXY`
- Simulated blocked-IP incidents are created pre-closed with a full resolution trail

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18 + Vite + TypeScript |
| UI / Charts | Recharts, Lucide React, custom CSS |
| Backend | Flask 3 + flask-smorest (OpenAPI) |
| Auth | Authlib (Google & Microsoft OAuth) + Flask-JWT-Extended |
| Database | MongoDB Atlas |
| AI Chat | Groq API |
| ML | scikit-learn (Isolation Forest), joblib, NumPy |
| Rate Limiting | Flask-Limiter |

---

## Project Structure

```
SIEM-Main/
├── frontend/                     # React + Vite + TypeScript
│   └── src/
│       ├── components/           # StatsCharts, IncidentsTable, ThreatIntelPanel,
│       │                         #   IncidentModal, IPDetailModal, ManageIncidentSidebar,
│       │                         #   ChatMessage, ChatInput
│       ├── pages/                # DashboardPage, AIChatPage, LoginPage
│       ├── hooks/                # useAuth, useChat
│       └── services/             # api.ts, auth.ts
└── backend/
    ├── app.py                    # Entry point (app factory)
    ├── requirements.txt
    ├── siem_app/                 # Flask application package
    │   ├── app_factory.py        # App factory + startup hooks
    │   ├── auth.py               # OAuth + JWT
    │   ├── config.py             # App config + OpenAPI settings
    │   ├── db.py                 # MongoDB connection helper
    │   ├── scorer.py             # ML scoring logic
    │   ├── ai_utils.py           # Groq AI chat utilities
    │   ├── schemas.py            # Marshmallow schemas
    │   ├── serialize.py          # BSON → JSON helpers
    │   └── routes/
    │       ├── incidents.py      # CRUD + close + auto-close
    │       ├── stats.py          # Dashboard aggregations
    │       ├── threat.py         # Threat intel + block/unblock
    │       ├── scoring.py        # ML score endpoints
    │       ├── simulate.py       # Live incident simulator
    │       ├── chat.py           # AI chat endpoint
    │       └── logs.py           # Health check + file logs
    └── ai-model/
        ├── data/
        │   ├── anomaly_scores.csv
        │   └── ip_reputation_db.json
        └── model/                # Trained Isolation Forest + scaler
```

---

## Getting Started

### Prerequisites
- Node.js 18+
- Python 3.11+
- MongoDB Atlas cluster

### Backend Setup

```bash
cd backend
pip install -r requirements.txt
```

Create `backend/.env`:
```env
MONGODB_URI=mongodb+srv://<user>:<pass>@<cluster>.mongodb.net/
DB_NAME=siem_db
JWT_SECRET_KEY=change-this-secret
FLASK_SECRET_KEY=change-this-secret
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
MICROSOFT_CLIENT_ID=...
MICROSOFT_CLIENT_SECRET=...
GROQ_API_KEY=...
FRONTEND_URL=http://localhost:5173
```

Start the backend:
```bash
python app.py
```

- API: `http://localhost:5000`
- Swagger UI: `http://localhost:5000/docs`
- OpenAPI spec: `http://localhost:5000/openapi.json`

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

Runs on `http://localhost:5173`

---

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/health` | — | Liveness check |
| GET | `/api/logs` | — | File-based log lines |
| POST | `/api/score` | — | Score a single log entry |
| POST | `/api/score/batch` | — | Batch score log entries |
| GET | `/api/incidents` | JWT | List incidents (paginated, filtered) |
| GET | `/api/incidents/count` | JWT | Total incident count |
| PATCH | `/api/incidents/<id>/status` | JWT | Update incident status |
| POST | `/api/incidents/close` | JWT | Close / resolve incident |
| POST | `/api/incidents/auto-close-normal` | JWT | Auto-close all Normal incidents |
| GET | `/api/stats/dashboard` | JWT | Aggregated dashboard stats |
| GET | `/api/threat-intel` | JWT | All threat intel entries |
| GET | `/api/ip-info/<ip>` | — | IP info (DB + JSON fallback) |
| POST | `/api/threat-intel/block` | JWT | Block an IP |
| POST | `/api/threat-intel/unblock/<ip>` | JWT | Unblock an IP |
| POST | `/api/chat` | JWT | AI analyst chat |
| POST | `/api/simulate/incidents` | JWT | Generate simulated incidents |
| GET | `/auth/google` | — | Google OAuth login |
| GET | `/auth/google/callback` | — | Google OAuth callback |
| GET | `/auth/microsoft` | — | Microsoft OAuth login |
| GET | `/auth/microsoft/callback` | — | Microsoft OAuth callback |

---

## How the ML Pipeline Works

1. Raw log features (failed logins, bytes out, connections, travel speed, hour of day, privilege level) are fed into a trained **Isolation Forest** model.
2. The model outputs a raw anomaly score which is inverted and normalised to a **risk score (0–100)**.
3. A **priority score** is calculated: `risk×0.4 + privilege×0.25 + ip_reputation×0.2 + attack_type×0.15`.
4. **Severity** is derived from risk score thresholds (critical ≥ 75, high ≥ 50, medium ≥ 30, low < 30).
5. Incident records are enriched with city/country/ISP data from `ip_reputation_db.json` before being served to the frontend.


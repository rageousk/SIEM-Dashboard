# SIEM Dashboard - Cyberpunks

A Security Information and Event Management (SIEM) dashboard that displays security incidents with real-time threat intelligence, powered by a Flask backend and React frontend.

---

**Documentation generated with:** OpenCode (AI coding assistant powered by big-pickle model)

## What It Does

Displays security incidents from a MongoDB Atlas database with ML-powered anomaly detection and integrated threat intelligence.

## Features

### Dashboard & Visualization
- **Stats Cards** - Total incidents, critical alerts, average risk score, brute force counts, average priority score
- **Severity Distribution** - Pie chart showing critical/high/medium/low breakdown with percentages
- **Attack Types** - Bar chart displaying Brute Force, Impossible Travel, Data Exfiltration, Port Scan, After Hours, Beaconing
- **Risk Score Distribution** - Histogram of risk scores across incidents
- **Hourly Activity** - Line chart showing incident frequency by hour

### Threat Intelligence Panel
- Displays malicious IPs from `ip_reputation_db.json`
- Shows location (city, country), ISP, risk score, threat types
- Detects TOR nodes, VPNs, proxies, datacenters
- Pagination with 7 IPs per page

### Incidents Table
- **Sortable** - Click column headers to sort
- **Filterable** - Filter by severity, attack type, privilege level
- **Searchable** - Full-text search across all fields
- **Paginated** - 5/10/25/50/100 rows per page

### Columns
- Severity, Priority, Risk Score, Attack Type
- Source IP (clickable) with Location (city, country)
- Role, User, Privilege
- Failed Logins (1min), Bytes Out (10min), Connections (1min)
- Hour of Day, Threat Flags

### Incident Details Modal
- Click any source IP to view full incident details
- Shows complete incident data with IP threat intel lookup
- Block IP action available

## Tech Stack

- **Frontend**: React + Vite + TypeScript + Recharts
- **Backend**: Flask (Python) + MongoDB Atlas
- **ML**: Isolation Forest anomaly detection model

## Getting Started

### Prerequisites
- Node.js 18+
- Python 3.8+
- MongoDB Atlas account

### Backend Setup

```bash
cd backend/ai-model
pip install flask flask-cors pymongo python-dotenv joblib numpy
```

Create `.env` file:
```
MONGODB_URI=mongodb+srv://...
```

Start backend:
```bash
python scoring_service.py
```
Runs on `http://localhost:5001`

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```
Runs on `http://localhost:5173`

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Health check |
| `/score` | POST | Score single log |
| `/score/batch` | POST | Score multiple logs |
| `/incidents` | GET | Get incidents (paginated) |
| `/incidents/count` | GET | Total incidents count |
| `/threat-intel` | GET | All threat intel IPs |
| `/threat-intel/<ip>` | GET | Threat intel for specific IP |
| `/ip-info/<ip>` | GET | Full IP info (DB + JSON) |
| `/ip/<ip>` | GET | IP lookup in threat intel |

## Project Structure

```
Cyberpunks/
├── frontend/
│   ├── src/
│   │   ├── components/   # StatsCharts, IncidentsTable, ThreatIntelPanel, IncidentModal
│   │   ├── pages/         # DashboardPage
│   │   └── services/      # API functions
│   └── package.json
├── backend/
│   └── ai-model/
│       ├── scoring_service.py   # Flask API
│       ├── model/               # ML model & scaler
│       ├── data/                # IP reputation database
│       └── .env                 # Environment variables
└── README.md
```

## How It Was Accomplished

### Data Pipeline
- Connected React frontend to MongoDB Atlas via Flask REST API
- Backend enriches incident data by cross-referencing `ip_reputation_db.json` for each source/destination IP
- Location data (city, country) appended to incidents before sending to frontend

### Anomaly Detection
- Trained Isolation Forest model on security log features (failed logins, bytes out, connections, travel speed, hour of day)
- Model outputs anomaly scores (0-100) inverted to calculate risk scores
- Priority scores calculated using weighted formula: risk (40%) + privilege (25%) + IP reputation (20%) + attack type (15%)
- Severity derived from risk score thresholds (critical ≥75, high ≥50, medium ≥30, low <30)

### Frontend Architecture
- React with TypeScript for type-safe component development
- Recharts for interactive visualizations (pie, bar, line charts)
- Lucide React for iconography
- CSS custom properties for consistent theming with dark cyber-security aesthetic

### User Experience
- Source IPs made clickable to open incident detail modals
- Implemented full-text search across all incident fields
- Multi-column sorting (priority, risk, timestamp, etc.)
- Pagination with configurable page sizes (5/10/25/50/100)
- Real-time clock display with 1-second updates
- Loading states and error handling for API failures

### Visual Design
- Dark theme with cyan accent colors matching security operations aesthetic
- Responsive layout with full screen width utilization
- Gradient background orbs for visual depth
- Color-coded severity (critical=red, high=orange, medium=yellow, low=green)
- Tooltips on charts showing detailed values on hover
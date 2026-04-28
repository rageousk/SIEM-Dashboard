import { useState, useEffect, useMemo, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, Activity, AlertTriangle, RefreshCw, Loader2, MessageSquare, X, Check, Sun, Moon } from 'lucide-react';
import { fetchIncidents, fetchIncidentsCount, fetchThreatIntel, lookupIPFullInfo, updateIncidentStatus, updateIncidentAssignee } from '../services/api';
import { logoutUser } from '../services/auth';
import type { Incident, IPInfo } from '../services/api';
import { StatsCharts } from '../components/StatsCharts';
import { ThreatIntelPanel } from '../components/ThreatIntelPanel';
import { IncidentsTable } from '../components/IncidentsTable';
import { IncidentModal } from '../components/IncidentModal';
import './DashboardPage.css';

export default function DashboardPage() {
  const navigate = useNavigate();
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    return (localStorage.getItem('theme') as 'light' | 'dark') || 'dark';
  });
  const [threatIntel, setThreatIntel] = useState<IPInfo[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [selectedIPInfo, setSelectedIPInfo] = useState<IPInfo | null>(null);
  const [currentTime, setCurrentTime] = useState(new Date());
  const [totalCount, setTotalCount] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [threatPage, setThreatPage] = useState(1);
  const [timeFilter, setTimeFilter] = useState('all');
  const [dateFilter, setDateFilter] = useState('');
  const [timeRangeStart, setTimeRangeStart] = useState('');
  const [timeRangeEnd, setTimeRangeEnd] = useState('');
  const [customDateStart, setCustomDateStart] = useState('');
  const [customDateEnd, setCustomDateEnd] = useState('');
  const THREAT_PAGE_SIZE = 7;

  const getTimeFilterParams = () => {
    if (timeFilter === 'all') return {};
    
    const now = new Date();
    let startDate = new Date();
    
    switch (timeFilter) {
      case '30m':
        startDate = new Date(now.getTime() - 30 * 60 * 1000);
        break;
      case '1h':
        startDate = new Date(now.getTime() - 60 * 60 * 1000);
        break;
      case '4h':
        startDate = new Date(now.getTime() - 4 * 60 * 60 * 1000);
        break;
      case '24h':
        startDate = new Date(now.getTime() - 24 * 60 * 60 * 1000);
        break;
      case '48h':
        startDate = new Date(now.getTime() - 48 * 60 * 60 * 1000);
        break;
      case '72h':
        startDate = new Date(now.getTime() - 72 * 60 * 60 * 1000);
        break;
      case '7d':
        startDate = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
        break;
      case '14d':
        startDate = new Date(now.getTime() - 14 * 24 * 60 * 60 * 1000);
        break;
      case '30d':
        startDate = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
        break;
      default:
        return {};
    }
    
    return { start_date: startDate.toISOString() };
  };

  const getDateFilter = () => dateFilter;
  
  const getTimeRangeFilter = () => {
    if (!timeRangeStart || !timeRangeEnd) return {};
    return { time_start: timeRangeStart, time_end: timeRangeEnd };
  };

  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    async function loadData() {
      setIsLoading(true);
      setError(null);
      try {
        const [incidentsData, threatData, countData] = await Promise.all([
          fetchIncidents(100000),
          fetchThreatIntel(),
          fetchIncidentsCount(),
        ]);
        setIncidents(incidentsData);
        setThreatIntel(threatData);
        setTotalCount(countData.count);
      } catch (err) {
        console.error('Failed to load data:', err);
        setError('Failed to connect to backend. Make sure the scoring service is running on port 5000.');
      } finally {
        setIsLoading(false);
      }
    }
    loadData();
  }, []);

  const threatTotalPages = Math.ceil(threatIntel.length / THREAT_PAGE_SIZE);
  const paginatedThreatIntel = useMemo(() => {
    const start = (threatPage - 1) * THREAT_PAGE_SIZE;
    return threatIntel.slice(start, start + THREAT_PAGE_SIZE);
  }, [threatIntel, threatPage]);

  const stats = useMemo(() => {
    const total = incidents.length;
    const critical = incidents.filter(i => i.severity === 'critical' || (i.anomaly_score ?? 0) >= 75).length;
    const avgRisk = total > 0 ? Math.round(incidents.reduce((sum, i) => sum + (i.anomaly_score ?? 0), 0) / total) : 0;
    const bruteForce = incidents.filter(i => i.label === 'Brute Force').length;
    const avgPriority = total > 0 ? Math.round(incidents.reduce((sum, i) => sum + (i.priority_score ?? 0), 0) / total) : 0;
    return { total, critical, avgRisk, bruteForce, avgPriority };
  }, [incidents]);

  const severityData = useMemo(() => {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    incidents.forEach(i => {
      let sev = i.severity;
      if (!sev) {
        const score = i.anomaly_score ?? i.risk_score ?? 0;
        sev = deriveSeverity(score);
      }
      if (sev && counts[sev] !== undefined) {
        counts[sev]++;
      } else {
        counts.low++;
      }
    });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [incidents]);

  const attackTypeData = useMemo(() => {
    const counts: Record<string, number> = {};
    incidents.forEach(i => {
      const label = i.label || 'Unknown';
      counts[label] = (counts[label] || 0) + 1;
    });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [incidents]);

  const riskDistributionData = useMemo(() => {
    const buckets = ['0-20', '21-40', '41-60', '61-80', '81-100'];
    const counts = buckets.map(() => 0);
    incidents.forEach(i => {
      const idx = Math.min(4, Math.floor((i.anomaly_score ?? 0) / 20));
      counts[idx]++;
    });
    return buckets.map((name, i) => ({ name, count: counts[i] }));
  }, [incidents]);

  const hourlyData = useMemo(() => {
    const hours = Array.from({ length: 24 }, (_, i) => ({ hour: i, count: 0 }));
    incidents.forEach(i => {
      if (i.hour_of_day >= 0 && i.hour_of_day < 24) {
        hours[i.hour_of_day].count++;
      }
    });
    return hours;
  }, [incidents]);

  const handleIPClick = useCallback(async (ip: string, incident: Incident) => {
    setSelectedIncident(incident);
    setSelectedIPInfo(null);
    
    try {
      const ipInfo = await lookupIPFullInfo(ip);
      if (ipInfo && !('error' in ipInfo)) {
        setSelectedIPInfo(ipInfo);
      }
    } catch (err) {
      console.error('Failed to lookup IP:', err);
    }
  }, []);

  const handleLogout = useCallback(() => {
    logoutUser();
    navigate('/login');
  }, [navigate]);

  const handleStatusChange = useCallback(async (incidentId: string, status: string) => {
    console.log('Updating status:', incidentId, status);
    try {
      await updateIncidentStatus(incidentId, status);
      setIncidents(prev => prev.map(inc => 
        String(inc._id) === incidentId ? { ...inc, status: status as Incident['status'] } : inc
      ));
    } catch (err) {
      console.error('Failed to update status:', err);
    }
  }, []);

  const handleAssigneeChange = useCallback(async (incidentId: string, assignedTo: string) => {
    console.log('Updating assignee:', incidentId, assignedTo);
    try {
      await updateIncidentAssignee(incidentId, assignedTo);
      setIncidents(prev => prev.map(inc => 
        String(inc._id) === incidentId ? { ...inc, assigned_to: assignedTo } : inc
      ));
    } catch (err) {
      console.error('Failed to update assignee:', err);
    }
  }, []);

  const closeModal = useCallback(() => {
    setSelectedIncident(null);
    setSelectedIPInfo(null);
  }, []);

  return (
    <div className="siem-dashboard">
      <div className="gradient-canvas">
        <div className="gradient-orb orb-1" />
        <div className="gradient-orb orb-2" />
        <div className="gradient-orb orb-3" />
        <div className="gradient-orb orb-4" />
        <div className="noise-overlay" />
      </div>

      <header className="siem-header">
        <div className="header-brand">
          <div className="brand-mark" style={{ display: 'flex', alignItems: 'center' }}>
            <svg width="28" height="28" viewBox="0 0 28 28" fill="none">
              <polygon points="14,2 26,8 26,20 14,26 2,20 2,8" stroke="#00d4ff" strokeWidth="1.5" fill="none" />
              <polygon points="14,7 21,11 21,18 14,22 7,18 7,11" stroke="#00d4ff" strokeWidth="1" fill="rgba(0,212,255,0.08)" />
              <circle cx="14" cy="14" r="2.5" fill="#00d4ff" />
            </svg>
          </div>
          <div className="brand-text">
             <span className="brand-name">AI<span className="brand-accent">·SIEM</span></span>
            <span className="brand-sub">Dashboard</span>
          </div>
        </div>
        <div className="header-info">
          <button className="chat-nav-btn" onClick={() => navigate('/chat')} title="AI Chat">
            <MessageSquare size={16} />
            <span>AI Assistant</span>
          </button>
          <select 
            className="time-filter-select"
            value={timeFilter}
            onChange={(e) => setTimeFilter(e.target.value)}
          >
            <option value="all">All Time</option>
            <option value="30m">Last 30 min</option>
            <option value="1h">Last 1 hour</option>
            <option value="4h">Last 4 hours</option>
            <option value="24h">Last 24 hours</option>
            <option value="48h">Last 48 hours</option>
            <option value="72h">Last 3 days</option>
            <option value="7d">Last 7 days</option>
            <option value="14d">Last 14 days</option>
            <option value="30d">Last 30 days</option>
          </select>
          <input 
            type="date" 
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            className="date-input"
            placeholder="Filter by Date"
          />
          <span className="time-range-label">From:</span>
          <input 
            type="time" 
            value={timeRangeStart}
            onChange={(e) => setTimeRangeStart(e.target.value)}
            className="time-input"
            placeholder="Start"
          />
          <span className="time-range-label">To:</span>
          <input 
            type="time" 
            value={timeRangeEnd}
            onChange={(e) => setTimeRangeEnd(e.target.value)}
            className="time-input"
            placeholder="End"
          />
          <button className="chat-nav-btn" onClick={handleLogout} title="Sign out">
            <span>Sign Out</span>
          </button>
          <div className="info-pill">
            <span className="pill-dot" />
            LIVE
          </div>
          <div className="info-pill info-pill-dim">
            <Clock size={12} />
            {currentTime.toLocaleTimeString()}
          </div>
          <div className="info-pill info-pill-dim">
            <Activity size={12} />
            {stats.total} Events
          </div>
        </div>
      </header>

      <main className="dashboard-main">
        {isLoading && (
          <div className="loading-state">
            <Loader2 className="loading-spinner" size={48} />
            <p>Connecting to MongoDB Atlas...</p>
          </div>
        )}

        {error && (
          <div className="error-state">
            <AlertTriangle size={48} />
            <p>{error}</p>
            <button className="retry-btn" onClick={() => window.location.reload()}>
              <RefreshCw size={16} />
              Retry
            </button>
          </div>
        )}

        {!isLoading && !error && (
          <>
            <StatsCharts
              stats={stats}
              severityData={severityData}
              attackTypeData={attackTypeData}
              riskDistributionData={riskDistributionData}
              hourlyData={hourlyData}
              totalIncidents={totalCount ?? incidents.length}
            />

            <ThreatIntelPanel
              threatIntel={paginatedThreatIntel}
              threatPage={threatPage}
              threatTotalPages={threatTotalPages}
              setThreatPage={setThreatPage}
            />

            <IncidentsTable
              incidents={incidents}
              onIPClick={handleIPClick}
              onStatusChange={handleStatusChange}
              onAssigneeChange={handleAssigneeChange}
            />
          </>
        )}
      </main>

      {selectedIncident && (
        <IncidentModal
          incident={selectedIncident}
          ipInfo={selectedIPInfo}
          onClose={closeModal}
        />
      )}
    </div>
  );
}
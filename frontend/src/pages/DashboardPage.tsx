import { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, Activity, AlertTriangle, RefreshCw, Loader2, MessageSquare, Sun, Moon, ChevronDown, Calendar } from 'lucide-react';
import { fetchIncidents, fetchIncidentsCount, fetchThreatIntel, lookupIPFullInfo, updateIncidentStatus, updateIncidentAssignee, manageIncident } from '../services/api';
import { logoutUser } from '../services/auth';
import type { Incident, IPInfo, ManageIncidentPayload } from '../services/api';
import { StatsCharts } from '../components/StatsCharts';
import { ThreatIntelPanel } from '../components/ThreatIntelPanel';
import { IncidentsTable } from '../components/IncidentsTable';
import { IncidentModal } from '../components/IncidentModal';
import { IPDetailModal } from '../components/IPDetailModal';
import { ManageIncidentSidebar } from '../components/ManageIncidentSidebar';
import './DashboardPage.css';

export default function DashboardPage() {
  const navigate = useNavigate();
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    return (localStorage.getItem('theme') as 'light' | 'dark') || 'dark';
  });
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  }, [theme]);
  const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');
  const [threatIntel, setThreatIntel] = useState<IPInfo[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [selectedIPDetail, setSelectedIPDetail] = useState<{ ip: string; info: IPInfo | null; loading: boolean } | null>(null);
  const [manageSidebarIncident, setManageSidebarIncident] = useState<{ incident: Incident; status: 'resolved' } | null>(null);
  const [currentTime, setCurrentTime] = useState(new Date());
  const [totalCount, setTotalCount] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [threatPage, setThreatPage] = useState(1);
  const [timeFilter, setTimeFilter] = useState('all');
  const [showTimeDropdown, setShowTimeDropdown] = useState(false);
  const [showCustomPicker, setShowCustomPicker] = useState(false);
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const timeDropdownRef = useRef<HTMLDivElement>(null);
  const THREAT_PAGE_SIZE = 7;

  const TIME_PRESETS = [
    { value: '30m', label: 'Last 30 minutes' },
    { value: '1h',  label: 'Last hour' },
    { value: '4h',  label: 'Last 4 hours' },
    { value: '12h', label: 'Last 12 hours' },
    { value: '24h', label: 'Last 24 hours' },
    { value: '48h', label: 'Last 48 hours' },
    { value: '72h', label: 'Last 3 days' },
    { value: '7d',  label: 'Last 7 days' },
    { value: 'all', label: 'All Time' },
    { value: 'custom', label: 'Custom' },
  ];

  const timeFilterLabel = useMemo(() => {
    if (timeFilter === 'custom' && customFrom && customTo) return `${customFrom} → ${customTo}`;
    return TIME_PRESETS.find(p => p.value === timeFilter)?.label || 'All Time';
  }, [timeFilter, customFrom, customTo]);

  // Close time dropdown when clicking outside
  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (timeDropdownRef.current && !timeDropdownRef.current.contains(e.target as Node)) {
        setShowTimeDropdown(false);
        setShowCustomPicker(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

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

  const deriveSeverity = (score: number): string => {
    if (score >= 75) return 'critical';
    if (score >= 50) return 'high';
    if (score >= 25) return 'medium';
    return 'low';
  };

  const handleRefresh = useCallback(async () => {
    setIsRefreshing(true);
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
      console.error('Failed to refresh data:', err);
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  // Filter incidents by the selected time range
  const filteredIncidents = useMemo(() => {
    if (!timeFilter || timeFilter === 'all') return incidents;
    if (timeFilter === 'custom') {
      return incidents.filter(inc => {
        if (!inc.timestamp) return true;
        const t = new Date(inc.timestamp).getTime();
        const from = customFrom ? new Date(customFrom).getTime() : null;
        const to   = customTo   ? new Date(customTo).getTime()   : null;
        if (from && t < from) return false;
        if (to   && t > to)   return false;
        return true;
      });
    }
    const msMap: Record<string, number> = {
      '30m': 30 * 60 * 1000,
      '1h':  60 * 60 * 1000,
      '4h':  4 * 60 * 60 * 1000,
      '12h': 12 * 60 * 60 * 1000,
      '24h': 24 * 60 * 60 * 1000,
      '48h': 48 * 60 * 60 * 1000,
      '72h': 72 * 60 * 60 * 1000,
      '7d':  7 * 24 * 60 * 60 * 1000,
    };
    const ms = msMap[timeFilter];
    if (!ms) return incidents;
    const cutoff = Date.now() - ms;
    return incidents.filter(inc => {
      if (!inc.timestamp) return true;
      return new Date(inc.timestamp).getTime() >= cutoff;
    });
  }, [incidents, timeFilter, customFrom, customTo]);

  // Only show threat intel IPs that actually appear in the time-filtered incidents
  const filteredThreatIntel = useMemo(() => {
    const incidentIPs = new Set<string>();
    filteredIncidents.forEach(inc => {
      if (inc.source_ip) incidentIPs.add(inc.source_ip);
      if (inc.dest_ip) incidentIPs.add(inc.dest_ip);
    });
    return threatIntel.filter(t => incidentIPs.has(t.ip));
  }, [threatIntel, filteredIncidents]);

  // Reset to page 1 when time filter changes
  useEffect(() => { setThreatPage(1); }, [filteredThreatIntel]);

  const threatTotalPages = Math.ceil(filteredThreatIntel.length / THREAT_PAGE_SIZE);
  const paginatedThreatIntel = useMemo(() => {
    const start = (threatPage - 1) * THREAT_PAGE_SIZE;
    return filteredThreatIntel.slice(start, start + THREAT_PAGE_SIZE);
  }, [filteredThreatIntel, threatPage]);

  const stats = useMemo(() => {
    const total = filteredIncidents.length;
    const critical = filteredIncidents.filter(i => i.severity === 'critical' || (i.anomaly_score ?? 0) >= 75).length;
    const avgRisk = total > 0 ? Math.round(filteredIncidents.reduce((sum, i) => sum + (i.anomaly_score ?? 0), 0) / total) : 0;
    const bruteForce = filteredIncidents.filter(i => i.label === 'Brute Force').length;
    const avgPriority = total > 0 ? Math.round(filteredIncidents.reduce((sum, i) => sum + (i.priority_score ?? 0), 0) / total) : 0;
    return { total, critical, avgRisk, bruteForce, avgPriority };
  }, [filteredIncidents]);

  const severityData = useMemo(() => {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    filteredIncidents.forEach(i => {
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
    return Object.entries(counts)
      .filter(([, value]) => value > 0)
      .map(([name, value]) => ({ name, value }));
  }, [filteredIncidents]);

  const attackTypeData = useMemo(() => {
    const counts: Record<string, number> = {};
    filteredIncidents.forEach(i => {
      const label = i.label || 'Unknown';
      counts[label] = (counts[label] || 0) + 1;
    });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [filteredIncidents]);

  const analystData = useMemo(() => {
    const ALL_ANALYSTS = ['Sahil', 'Aabaan', 'Tyler', 'Johnny Silverhand', 'Basma'];
    const counts: Record<string, number> = {};
    ALL_ANALYSTS.forEach(a => { counts[a] = 0; });
    filteredIncidents.forEach(i => {
      if (i.status === 'resolved' && i.assigned_to) {
        if (counts[i.assigned_to] !== undefined) {
          counts[i.assigned_to]++;
        } else {
          counts[i.assigned_to] = 1;
        }
      }
    });
    return Object.entries(counts)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);
  }, [filteredIncidents]);

  const topIPsData = useMemo(() => {
    const counts: Record<string, number> = {};
    filteredIncidents.forEach(i => {
      if (i.source_ip) counts[i.source_ip] = (counts[i.source_ip] || 0) + 1;
    });
    return Object.entries(counts)
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }, [filteredIncidents]);

  const hourlyData = useMemo(() => {
    const hours = Array.from({ length: 24 }, (_, i) => ({ hour: i, count: 0 }));
    filteredIncidents.forEach(i => {
      if (i.hour_of_day >= 0 && i.hour_of_day < 24) {
        hours[i.hour_of_day].count++;
      }
    });
    return hours;
  }, [filteredIncidents]);

  const handleIPClick = useCallback(async (ip: string, _incident: Incident) => {
    if (!ip) return;
    setSelectedIPDetail({ ip, info: null, loading: true });
    try {
      const ipInfo = await lookupIPFullInfo(ip);
      setSelectedIPDetail({ ip, info: ipInfo as IPInfo | null, loading: false });
    } catch {
      setSelectedIPDetail({ ip, info: null, loading: false });
    }
  }, []);

  const handleIncidentClick = useCallback((incident: Incident) => {
    setSelectedIncident(incident);
  }, []);

  const handleLogout = useCallback(() => {
    logoutUser();
    navigate('/login');
  }, [navigate]);

  const handleStatusChange = useCallback(async (incidentId: string, status: string) => {
    console.log('Updating status:', incidentId, status);
    try {
      const updated = await updateIncidentStatus(incidentId, status);
      setIncidents(prev => prev.map(inc => {
        if (String(inc._id) !== incidentId) return inc;
        return updated
          ? { ...inc, ...updated }
          : { ...inc, status: status as Incident['status'], updated_at: new Date().toISOString() };
      }));
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to update status';
      alert(msg);
      console.error('Failed to update status:', err);
    }
  }, []);

  const handleOpenManageSidebar = useCallback((incident: Incident, status: 'resolved') => {
    setManageSidebarIncident({ incident, status });
  }, []);

  const handleManageIncidentConfirm = useCallback(async (incidentId: string, payload: ManageIncidentPayload) => {
    try {
      const result = await manageIncident(incidentId, payload);
      if (result.success && result.data) {
        setIncidents(prev => prev.map(inc =>
          String(inc._id) === incidentId ? { ...inc, ...result.data } : inc
        ));
      } else {
        // Optimistic fallback
        setIncidents(prev => prev.map(inc =>
          String(inc._id) === incidentId
            ? { ...inc, status: payload.status as Incident['status'], updated_at: new Date().toISOString(), ...payload }
            : inc
        ));
      }
      setManageSidebarIncident(null);
    } catch (err) {
      console.error('Failed to manage incident:', err);
    }
  }, []);

  const handleAssigneeChange = useCallback(async (incidentId: string, assignedTo: string) => {
    // Optimistic update immediately — treat null/undefined status as 'new'
    setIncidents(prev => prev.map(inc => {
      if (String(inc._id) !== incidentId) return inc;
      const currentStatus = inc.status || 'new';
      const newStatus =
        assignedTo && currentStatus === 'new' ? 'active' :
        !assignedTo && currentStatus === 'active' ? 'new' :
        currentStatus;
      return { ...inc, assigned_to: assignedTo, status: newStatus as Incident['status'], updated_at: new Date().toISOString() };
    }));
    try {
      const updated = await updateIncidentAssignee(incidentId, assignedTo);
      // Reconcile with server — preserve promoted status if backend returns null status
      if (updated) {
        setIncidents(prev => prev.map(inc => {
          if (String(inc._id) !== incidentId) return inc;
          const merged = { ...inc, ...updated };
          // If backend returned null/undefined status, keep our computed status
          if (!merged.status) {
            const currentStatus = inc.status || 'new';
            merged.status = (assignedTo && currentStatus === 'new' ? 'active' :
              !assignedTo && currentStatus === 'active' ? 'new' :
              currentStatus) as Incident['status'];
          }
          return merged;
        }));
      }
    } catch (err) {
      console.error('Failed to update assignee:', err);
    }
  }, []);

  const closeModal = useCallback(() => {
    setSelectedIncident(null);
    setSelectedIPDetail(null);
  }, []); void closeModal;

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

          {/* Refresh button */}
          <button
            className="header-action-btn"
            onClick={handleRefresh}
            disabled={isRefreshing}
            title="Refresh data"
          >
            <RefreshCw size={14} className={isRefreshing ? 'spin-icon' : ''} />
            <span>Refresh</span>
          </button>

          {/* Time Range dropdown */}
          <div className="time-range-wrapper" ref={timeDropdownRef}>
            <button
              className="time-range-btn"
              onClick={() => { setShowTimeDropdown(v => !v); setShowCustomPicker(false); }}
            >
              <Clock size={13} />
              <span>{timeFilterLabel}</span>
              <ChevronDown size={12} className={showTimeDropdown ? 'chevron-open' : ''} />
            </button>

            {showTimeDropdown && (
              <div className="time-range-dropdown">
                {TIME_PRESETS.filter(p => p.value !== 'custom').map(preset => (
                  <button
                    key={preset.value}
                    className={`time-preset-item ${timeFilter === preset.value ? 'active' : ''}`}
                    onClick={() => {
                      setTimeFilter(preset.value);
                      setShowTimeDropdown(false);
                      setShowCustomPicker(false);
                    }}
                  >
                    {timeFilter === preset.value && <span className="preset-check">✓</span>}
                    {preset.label}
                  </button>
                ))}
                <div className="time-dropdown-divider" />
                <button
                  className={`time-preset-item ${timeFilter === 'custom' ? 'active' : ''}`}
                  onClick={() => setShowCustomPicker(v => !v)}
                >
                  <Calendar size={12} />
                  Custom range
                  {timeFilter === 'custom' && <span className="preset-check">✓</span>}
                </button>
                {showCustomPicker && (
                  <div className="custom-date-picker">
                    <div className="custom-date-row">
                      <label>From</label>
                      <input type="datetime-local" value={customFrom} onChange={e => setCustomFrom(e.target.value)} className="custom-date-input" />
                    </div>
                    <div className="custom-date-row">
                      <label>To</label>
                      <input type="datetime-local" value={customTo} onChange={e => setCustomTo(e.target.value)} className="custom-date-input" />
                    </div>
                    <div className="custom-date-actions">
                      <button className="custom-date-cancel" onClick={() => { setShowCustomPicker(false); setShowTimeDropdown(false); }}>Cancel</button>
                      <button
                        className="custom-date-apply"
                        onClick={() => {
                          setTimeFilter('custom');
                          setShowCustomPicker(false);
                          setShowTimeDropdown(false);
                        }}
                        disabled={!customFrom || !customTo}
                      >
                        Apply
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

           <button className="chat-nav-btn" onClick={handleLogout} title="Sign out">
             <span>Sign Out</span>
           </button>
           <button className="theme-toggle-btn" onClick={toggleTheme} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}>
             {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
             <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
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
              analystData={analystData}
              topIPsData={topIPsData}
              totalIncidents={filteredIncidents.length}
            />

            <ThreatIntelPanel
              threatIntel={paginatedThreatIntel}
              allThreatIntel={filteredThreatIntel}
              threatPage={threatPage}
              threatTotalPages={threatTotalPages}
              setThreatPage={setThreatPage}
              incidents={filteredIncidents}
              onIncidentClick={(incident) => { setSelectedIncident(incident); }}
              onStatusChange={handleStatusChange}
              onAssigneeChange={handleAssigneeChange}
              onManageIncident={handleOpenManageSidebar}
            />

            <IncidentsTable
              incidents={filteredIncidents}
              onIPClick={handleIPClick}
              onIncidentClick={handleIncidentClick}
              onStatusChange={handleStatusChange}
              onAssigneeChange={handleAssigneeChange}
              onManageIncident={handleOpenManageSidebar}
            />
          </>
        )}
      </main>

      {selectedIncident && (
        <IncidentModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onIPClick={(ip) => {
            setSelectedIncident(null);
            handleIPClick(ip, selectedIncident);
          }}
        />
      )}

      {selectedIPDetail && (
        <IPDetailModal
          ip={selectedIPDetail.ip}
          info={selectedIPDetail.info}
          loading={selectedIPDetail.loading}
          onClose={() => setSelectedIPDetail(null)}
          onBlocked={() => setSelectedIPDetail(d => d ? { ...d, info: d.info ? { ...d.info, status: 'Blocked' } : null } : null)}
        />
      )}

      {manageSidebarIncident && (
        <ManageIncidentSidebar
          incident={manageSidebarIncident.incident}
          initialStatus={manageSidebarIncident.status}
          onConfirm={handleManageIncidentConfirm}
          onCancel={() => setManageSidebarIncident(null)}
        />
      )}
    </div>
  );
}
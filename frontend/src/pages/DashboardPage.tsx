import { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, AlertTriangle, RefreshCw, Loader2, MessageSquare, Sun, Moon, ChevronDown, Calendar, User, LogOut } from 'lucide-react';
import { fetchIncidents, fetchThreatIntel, fetchBlockedIPs, lookupIPFullInfo, updateIncidentStatus, updateIncidentAssignee, manageIncident, simulateIncidents, SessionExpiredError } from '../services/api';
import { logoutUser, getCurrentUser } from '../services/auth';
import type { Incident, IPInfo, ManageIncidentPayload, BlockedIPEntry } from '../services/api';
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
  const [blockedIPs, setBlockedIPs] = useState<BlockedIPEntry[]>([]);
  const [showBlockedIPsModal, setShowBlockedIPsModal] = useState(false);
  const [showProfileMenu, setShowProfileMenu] = useState(false);
  const [showSignOutConfirm, setShowSignOutConfirm] = useState(false);
  const [currentTime, setCurrentTime] = useState(new Date());
  const [totalCount, setTotalCount] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [threatPage, setThreatPage] = useState(1);
  const [timeFilter, setTimeFilter] = useState('all');
  const [showTimeDropdown, setShowTimeDropdown] = useState(false);
  const [showCustomPicker, setShowCustomPicker] = useState(false);
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshLabel, setRefreshLabel] = useState<'refresh' | 'generating' | 'loading'>('refresh');
  const timeDropdownRef = useRef<HTMLDivElement>(null);
  const profileMenuRef = useRef<HTMLDivElement>(null);
  const THREAT_PAGE_SIZE = 7;

  useEffect(() => {
    function handleOutside(e: MouseEvent) {
      if (profileMenuRef.current && !profileMenuRef.current.contains(e.target as Node)) {
        setShowProfileMenu(false);
      }
    }
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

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
        const [incidentsData, threatData] = await Promise.all([
          fetchIncidents(100000),
          fetchThreatIntel(),
        ]);
        setIncidents(incidentsData);
        setThreatIntel(threatData);
        fetchBlockedIPs().then(setBlockedIPs).catch(() => {});
      } catch (err) {
        console.error('Failed to load data:', err);
        if (err instanceof SessionExpiredError) {
          setSessionExpired(true);
        } else {
          setError('Failed to connect to backend. Make sure the scoring service is running on port 5000.');
        }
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
    setRefreshLabel('generating');
    try {
      // Step 1: generate new live incidents
      await simulateIncidents();
    } catch {
      // non-fatal — continue to refresh even if simulation fails
    }
    setRefreshLabel('loading');
    try {
      const [incidentsData, threatData] = await Promise.all([
        fetchIncidents(100000),
        fetchThreatIntel(),
      ]);
      setIncidents(incidentsData);
      setThreatIntel(threatData);
      fetchBlockedIPs().then(setBlockedIPs).catch(() => {});
    } catch (err) {
      console.error('Failed to refresh data:', err);
      if (err instanceof SessionExpiredError) {
        setSessionExpired(true);
      }
    } finally {
      setIsRefreshing(false);
      setRefreshLabel('refresh');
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
    const critical = filteredIncidents.filter(i => i.severity === 'critical').length;
    const avgRisk = total > 0 ? Math.round(filteredIncidents.reduce((sum, i) => sum + (i.anomaly_score ?? 0), 0) / total) : 0;
    const resolvedSample = filteredIncidents.filter(i =>
      (i.status === 'resolved' || i.status === 'closed') && i.timestamp
    );
    const mttrMs = resolvedSample.length > 0
      ? resolvedSample.reduce((sum, i) => {
          const start = new Date(i.timestamp!).getTime();
          const end = new Date((i.resolved_at || i.updated_at || i.timestamp)!).getTime();
          return sum + Math.max(0, end - start);
        }, 0) / resolvedSample.length
      : 0;
    const mttrHours = Math.round(mttrMs / 1000 / 60 / 60 * 10) / 10;
    const mttrDisplay = mttrMs === 0 ? '—'
      : mttrHours < 1 ? `${Math.round(mttrMs / 1000 / 60)}m`
      : mttrHours < 24 ? `${mttrHours}h`
      : `${Math.round(mttrHours / 24 * 10) / 10}d`;
    const mttrGood = mttrHours > 0 && mttrHours < 4;
    const unresolved = filteredIncidents.filter(i => !i.status || i.status === 'new' || i.status === 'active').length;
    const newBacklog = filteredIncidents.filter(i => !i.status || i.status === 'new').length;
    const activeCount = filteredIncidents.filter(i => i.status === 'active').length;
    const closedCount = filteredIncidents.filter(i => i.status === 'resolved' || i.status === 'closed').length;
    const critHighUnresolved = filteredIncidents.filter(i =>
      (i.severity === 'critical' || i.severity === 'high') &&
      (!i.status || i.status === 'new' || i.status === 'active')
    ).length;
    const critUnresolved = filteredIncidents.filter(i =>
      i.severity === 'critical' && (!i.status || i.status === 'new' || i.status === 'active')
    ).length;
    return { total, critical, avgRisk, mttrDisplay, mttrGood, unresolved, newBacklog, activeCount, closedCount, critHighUnresolved, critUnresolved };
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
    const aiCount = filteredIncidents.filter(i => i.status === 'closed').length;
    const humanRows = Object.entries(counts)
      .map(([name, count]) => ({ name, count, isAI: false }))
      .sort((a, b) => b.count - a.count);
    return [{ name: 'AI_SIEM_PROXY', count: aiCount, isAI: true }, ...humanRows];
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
    setShowSignOutConfirm(true);
    setShowProfileMenu(false);
  }, []);

  const confirmSignOut = useCallback(() => {
    logoutUser();
    navigate('/login');
  }, [navigate]);

  const handleStatusChange = useCallback(async (incidentId: string, status: string) => {
    try {
      const updated = await updateIncidentStatus(incidentId, status);
      const applyUpdate = (inc: Incident): Incident =>
        updated ? { ...inc, ...updated } : { ...inc, status: status as Incident['status'], updated_at: new Date().toISOString() };
      setIncidents(prev => prev.map(inc => String(inc._id) !== incidentId ? inc : applyUpdate(inc)));
      setSelectedIncident(prev => prev && String(prev._id) === incidentId ? applyUpdate(prev) : prev);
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
        setSelectedIncident(prev =>
          prev && String(prev._id) === incidentId ? { ...prev, ...result.data } : prev
        );
      } else {
        // Optimistic fallback
        const updatedFields = { status: payload.status as Incident['status'], updated_at: new Date().toISOString(), ...payload };
        setIncidents(prev => prev.map(inc =>
          String(inc._id) === incidentId
            ? { ...inc, ...updatedFields }
            : inc
        ));
        setSelectedIncident(prev =>
          prev && String(prev._id) === incidentId ? { ...prev, ...updatedFields } : prev
        );
      }
      setManageSidebarIncident(null);
    } catch (err) {
      console.error('Failed to manage incident:', err);
    }
  }, []);

  const handleAssigneeChange = useCallback(async (incidentId: string, assignedTo: string) => {
    const computeNewStatus = (currentStatus: string): Incident['status'] =>
      (assignedTo && currentStatus === 'new' ? 'active' :
       !assignedTo && (currentStatus === 'active' || currentStatus === 'resolved') ? 'new' :
       currentStatus) as Incident['status'];

    // Optimistic update — incidents list
    setIncidents(prev => prev.map(inc => {
      if (String(inc._id) !== incidentId) return inc;
      const newStatus = computeNewStatus(inc.status || 'new');
      return { ...inc, assigned_to: assignedTo, status: newStatus, updated_at: new Date().toISOString() };
    }));
    // Optimistic update — open incident modal
    setSelectedIncident(prev => {
      if (!prev || String(prev._id) !== incidentId) return prev;
      const newStatus = computeNewStatus(prev.status || 'new');
      return { ...prev, assigned_to: assignedTo, status: newStatus, updated_at: new Date().toISOString() };
    });
    try {
      const updated = await updateIncidentAssignee(incidentId, assignedTo);
      if (updated) {
        const reconcile = (inc: Incident): Incident => {
          const merged = { ...inc, ...updated };
          if (!merged.status) merged.status = computeNewStatus(inc.status || 'new');
          return merged;
        };
        setIncidents(prev => prev.map(inc => String(inc._id) !== incidentId ? inc : reconcile(inc)));
        setSelectedIncident(prev => prev && String(prev._id) === incidentId ? reconcile(prev) : prev);
      }
    } catch (err) {
      console.error('Failed to update assignee:', err);
    }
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

          {/* Refresh button */}
          <button
            className="header-action-btn"
            onClick={handleRefresh}
            disabled={isRefreshing}
            title="Generate new incidents and refresh data"
          >
            <RefreshCw size={14} className={isRefreshing ? 'spin-icon' : ''} />
            <span>
              {refreshLabel === 'generating' ? 'Generating…' : refreshLabel === 'loading' ? 'Loading…' : 'Refresh'}
            </span>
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

          <div className={`info-pill ${sessionExpired ? 'info-pill-inactive' : error ? 'info-pill-offline' : ''}`}>
            <span className={`pill-dot ${sessionExpired ? 'pill-dot-inactive' : error ? 'pill-dot-offline' : ''}`} />
            {sessionExpired ? 'INACTIVE' : error ? 'OFFLINE' : 'LIVE'}
          </div>
          <div className="info-pill info-pill-dim">
            <Clock size={12} />
            {currentTime.toLocaleTimeString()}
          </div>
          <button className="theme-toggle-btn" onClick={toggleTheme} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}>
            {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
          </button>
          <div className="nav-separator" />
          <div className="nav-profile-wrapper" ref={profileMenuRef}>
            <button
              className="nav-profile-btn"
              onClick={() => setShowProfileMenu(v => !v)}
              title={getCurrentUser()}
            >
              <span className="nav-profile-avatar">
                {getCurrentUser().split('@')[0].charAt(0).toUpperCase()}
              </span>
              <ChevronDown size={11} className={showProfileMenu ? 'chevron-open' : ''} />
            </button>
            {showProfileMenu && (
              <div className="nav-profile-dropdown">
                <div className="nav-profile-dropdown-user">
                  <span className="nav-profile-dropdown-name">{getCurrentUser().split('@')[0]}</span>
                  <span className="nav-profile-dropdown-email">{getCurrentUser()}</span>
                </div>
                <div className="nav-profile-dropdown-divider" />
                <button
                  className="nav-profile-dropdown-item"
                  onClick={() => { setShowProfileMenu(false); logoutUser(); navigate('/login'); }}
                >
                  <User size={13} />
                  Sign in with different account
                </button>
                <button
                  className="nav-profile-dropdown-item nav-profile-dropdown-signout"
                  onClick={handleLogout}
                >
                  <LogOut size={13} />
                  Sign Out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="dashboard-main">
        {isLoading && (
          <div className="loading-state">
            <Loader2 className="loading-spinner" size={40} />
            <div className="loading-state-text">
              <span className="loading-state-title">Loading Dashboard</span>
              <span className="loading-state-sub">Fetching incidents and threat intelligence…</span>
            </div>
          </div>
        )}

        {error && (
          <div className="error-state">
            <AlertTriangle size={48} />
            <p>{error}</p>
            <button className="retry-btn" onClick={() => { logoutUser(); navigate('/login'); }}>
              <RefreshCw size={16} />
              Sign In Again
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
              blockedIPsCount={blockedIPs.length}
              onBlockedIPsClick={() => setShowBlockedIPsModal(true)}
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
          onIPClick={(ip) => handleIPClick(ip, selectedIncident)}
          onStatusChange={handleStatusChange}
          onAssigneeChange={handleAssigneeChange}
          onManageIncident={handleOpenManageSidebar}
        />
      )}

      {showBlockedIPsModal && (
        <div className="modal-overlay" onClick={() => setShowBlockedIPsModal(false)}>
          <div className="blocked-ips-modal" onClick={(e) => e.stopPropagation()}>
            <div className="blocked-ips-modal-header">
              <div>
                <h2>Blocked IPs</h2>
                <span className="blocked-ips-count">{blockedIPs.length} malicious address{blockedIPs.length !== 1 ? 'es' : ''} blocked</span>
              </div>
              <button className="modal-close" onClick={() => setShowBlockedIPsModal(false)}>✕</button>
            </div>
            <div className="blocked-ips-list">
              {blockedIPs.length === 0 ? (
                <div className="blocked-ips-empty">No IPs are currently blocked.</div>
              ) : (
                <table className="blocked-ips-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>Country</th>
                      <th>ISP</th>
                      <th>Risk Score</th>
                      <th>Blocked By</th>
                      <th>Blocked At</th>
                    </tr>
                  </thead>
                  <tbody>
                    {blockedIPs.map((entry) => (
                      <tr key={entry.ip}>
                        <td className="bip-ip"
                          onClick={() => handleIPClick(entry.ip, null as unknown as Incident)}
                          title="View IP details"
                        >{entry.ip}</td>
                        <td>{entry.country || '—'}</td>
                        <td className="bip-isp">{entry.isp || '—'}</td>
                        <td>
                          <span className={`bip-risk ${(entry.risk_score ?? 0) >= 75 ? 'bip-risk-high' : (entry.risk_score ?? 0) >= 50 ? 'bip-risk-med' : 'bip-risk-low'}`}>
                            {entry.risk_score ?? '—'}
                          </span>
                        </td>
                        <td className="bip-analyst">
                          {entry.blocked_by
                            ? entry.blocked_by.includes('@')
                              ? entry.blocked_by.split('@')[0]
                              : entry.blocked_by
                            : '—'}
                        </td>
                        <td className="bip-date">
                          {entry.blocked_at
                            ? new Date(entry.blocked_at).toLocaleString('en-US', { month: 'short', day: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', hour12: true })
                            : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}

      {selectedIPDetail && (
        <IPDetailModal
          ip={selectedIPDetail.ip}
          info={selectedIPDetail.info}
          loading={selectedIPDetail.loading}
          onClose={() => setSelectedIPDetail(null)}
          onBlocked={() => {
            setSelectedIPDetail(d => d ? { ...d, info: d.info ? { ...d.info, status: 'Blocked' } : null } : null);
            fetchBlockedIPs().then(setBlockedIPs).catch(() => {});
          }}
          onUnblocked={() => {
            setSelectedIPDetail(d => d ? { ...d, info: d.info ? { ...d.info, status: 'Active' } : null } : null);
            fetchBlockedIPs().then(setBlockedIPs).catch(() => {});
          }}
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

      {showSignOutConfirm && (
        <div className="signout-overlay" onClick={() => setShowSignOutConfirm(false)}>
          <div className="signout-dialog" onClick={e => e.stopPropagation()}>
            <div className="signout-dialog-icon">
              <LogOut size={26} />
            </div>
            <h3>Sign Out?</h3>
            <p>Are you sure you want to sign out of <strong>AI·SIEM</strong>?</p>
            <div className="signout-dialog-actions">
              <button className="signout-dialog-cancel" onClick={() => setShowSignOutConfirm(false)}>Cancel</button>
              <button className="signout-dialog-confirm" onClick={confirmSignOut}>Sign Out</button>
            </div>
          </div>
        </div>
      )}

      {sessionExpired && (
        <div className="session-expired-overlay">
          <div className="session-expired-dialog">
            <div className="session-expired-icon">
              <Lock size={28} />
            </div>
            <h3>Session Expired</h3>
            <p>Your session has timed out. Please sign in again to continue.</p>
            <button
              className="session-expired-btn"
              onClick={() => { logoutUser(); navigate('/login'); }}
            >
              Sign In Again
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
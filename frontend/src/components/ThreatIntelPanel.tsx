import { useState, useRef, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { Globe, Search, X, Shield, MapPin, Building2, ExternalLink } from 'lucide-react';
import type { IPInfo, Incident } from '../services/api';

// Default column widths (px) — order matches thead: ID, Sev, Label, Status, Assigned To, Timestamp
const DEFAULT_COL_WIDTHS = [86, 90, 160, 126, 168, 148];

interface ThreatIntelPanelProps {
  threatIntel: IPInfo[];
  allThreatIntel: IPInfo[];
  threatPage: number;
  threatTotalPages: number;
  setThreatPage: (page: number) => void;
  incidents: Incident[];
  onIncidentClick: (incident: Incident) => void;
  onStatusChange: (incidentId: string, status: string) => void;
  onAssigneeChange: (incidentId: string, assignedTo: string) => void;
  onManageIncident: (incident: Incident, status: 'resolved') => void;
}

const DATE_FMT: Intl.DateTimeFormatOptions = {
  month: '2-digit', day: '2-digit', year: '2-digit',
  hour: '2-digit', minute: '2-digit', hour12: true,
};

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6',
};
const STATUS_COLORS: Record<string, string> = {
  new: '#6366f1', active: '#f59e0b', resolved: '#22c55e', closed: '#6b7280',
};
const ASSIGNEE_OPTIONS = ['Sahil', 'Aabaan', 'Tyler', 'Johnny Silverhand', 'Basma'];

export function ThreatIntelPanel({
  threatIntel, allThreatIntel, threatPage, threatTotalPages, setThreatPage,
  incidents, onIncidentClick, onStatusChange, onAssigneeChange, onManageIncident,
}: ThreatIntelPanelProps) {
  const [openIP, setOpenIP] = useState<string | null>(null);
  const [popupPos, setPopupPos] = useState<{ top: number; left: number } | null>(null);
  const [ipSearch, setIpSearch] = useState('');
  const [drawerIntel, setDrawerIntel] = useState<IPInfo | null>(null);
  const popupRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());

  // Close popup on outside click
  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (popupRef.current && !popupRef.current.contains(e.target as Node)) {
        setOpenIP(null);
      }
    }
    document.addEventListener('mousedown', handleClick);
    return () => document.removeEventListener('mousedown', handleClick);
  }, []);

  // Reposition popup on scroll/resize
  const repositionPopup = useCallback(() => {
    if (!openIP) return;
    const btn = btnRefs.current.get(openIP);
    if (!btn) return;
    const r = btn.getBoundingClientRect();
    setPopupPos({ top: r.bottom + 6, left: r.left });
  }, [openIP]);

  useEffect(() => {
    if (!openIP) { setPopupPos(null); return; }
    repositionPopup();
    window.addEventListener('scroll', repositionPopup, true);
    window.addEventListener('resize', repositionPopup);
    return () => {
      window.removeEventListener('scroll', repositionPopup, true);
      window.removeEventListener('resize', repositionPopup);
    };
  }, [openIP, repositionPopup]);

  useEffect(() => {
    document.body.style.overflow = drawerIntel ? 'hidden' : '';
    return () => { document.body.style.overflow = ''; };
  }, [drawerIntel]);

  // Column resize state
  const [colWidths, setColWidths] = useState<number[]>(DEFAULT_COL_WIDTHS);
  const resizingCol = useRef<{ index: number; startX: number; startW: number } | null>(null);

  function startResize(e: React.MouseEvent, colIndex: number) {
    e.preventDefault();
    resizingCol.current = { index: colIndex, startX: e.clientX, startW: colWidths[colIndex] };

    function onMove(ev: MouseEvent) {
      if (!resizingCol.current) return;
      const delta = ev.clientX - resizingCol.current.startX;
      const newW = Math.max(60, resizingCol.current.startW + delta);
      setColWidths(prev => prev.map((w, i) => i === resizingCol.current!.index ? newW : w));
    }
    function onUp() {
      resizingCol.current = null;
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    }
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  }

  const COL_HEADERS = ['ID', 'Sev', 'Label', 'Status', 'Assigned To', 'Timestamp'];
  const ipIncidentMap = new Map<string, Incident[]>();
  incidents.forEach(inc => {
    [inc.source_ip, inc.dest_ip].filter(Boolean).forEach(ip => {
      if (!ip) return;
      if (!ipIncidentMap.has(ip)) ipIncidentMap.set(ip, []);
      ipIncidentMap.get(ip)!.push(inc);
    });
  });

  // Drawer incidents always fresh from live map
  const drawerIncidents = drawerIntel ? (ipIncidentMap.get(drawerIntel.ip) || []) : [];

  // IP search across full list
  const searchTrimmed = ipSearch.trim().toLowerCase();
  const searchResults = searchTrimmed.length >= 3
    ? allThreatIntel.filter(t =>
        t.ip.toLowerCase().includes(searchTrimmed) ||
        (t.isp || '').toLowerCase().includes(searchTrimmed) ||
        (t.city || t.location?.city || '').toLowerCase().includes(searchTrimmed) ||
        (t.country || t.location?.country || '').toLowerCase().includes(searchTrimmed)
      ).slice(0, 20)
    : [];

  function openDrawer(intel: IPInfo) {
    setDrawerIntel(intel);
    setOpenIP(null);
  }

  function handleStatusSelect(inc: Incident, newStatus: string) {
    if (newStatus === 'active' && !inc.assigned_to) {
      alert('Assign the incident to someone before setting it to Active.');
      return;
    }
    if (newStatus === 'resolved') {
      onManageIncident(inc, 'resolved');
    } else {
      onStatusChange(String(inc._id), newStatus);
    }
  }

  return (
    <section className="threat-intel-section">
      <div className="threat-intel-header">
        <h3 className="section-title">
          <Globe size={18} />
          Threat Intelligence
        </h3>
        <div className="threat-intel-search-box">
          <Search size={14} />
          <input
            type="text"
            placeholder="Search IP, ISP, country..."
            value={ipSearch}
            onChange={e => setIpSearch(e.target.value)}
            className="threat-intel-search-input"
          />
          {ipSearch && (
            <button className="threat-search-clear" onClick={() => setIpSearch('')} title="Clear search">
              <X size={12} />
            </button>
          )}
        </div>
      </div>

      {searchTrimmed.length >= 3 && (
        <div className="threat-search-results">
          <div className="threat-search-results-header">
            {searchResults.length} result{searchResults.length !== 1 ? 's' : ''} for "{ipSearch.trim()}"
          </div>
          {searchResults.length === 0 ? (
            <div className="threat-search-empty">No matching IPs found in threat database</div>
          ) : (
            <div className="threat-search-list">
              {searchResults.map(intel => {
                const linked = ipIncidentMap.get(intel.ip) || [];
                return (
                  <div key={intel.ip} className="threat-search-row">
                    <div className="tsr-left">
                      <button
                        className="threat-ip-btn"
                        onClick={() => openDrawer(intel)}
                        title={linked.length > 0 ? `View ${linked.length} linked incidents` : 'No linked incidents'}
                      >
                        {intel.ip}
                        {linked.length > 0 && <span className="threat-ip-badge">{linked.length}</span>}
                      </button>
                      <span className="tsr-isp">{intel.isp || 'N/A'}</span>
                    </div>
                    <div className="tsr-right">
                      <span className={`risk-badge risk-${(intel.risk_score ?? 0) >= 75 ? 'high' : (intel.risk_score ?? 0) >= 50 ? 'medium' : 'low'}`} style={{ fontSize: '11px', padding: '2px 8px' }}>
                        Risk {intel.risk_score ?? 'N/A'}
                      </span>
                      {(intel as { status?: string }).status === 'Blocked' && (
                        <span className="tsr-blocked">Blocked</span>
                      )}
                      <span className="tsr-incidents">{linked.length} incident{linked.length !== 1 ? 's' : ''}</span>
                      {linked.length > 0 && (
                        <button className="tsr-view-all" onClick={() => openDrawer(intel)}>
                          <ExternalLink size={12} /> View All
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="threat-intel-grid">
        {threatIntel.map((intel) => {
          const linked = ipIncidentMap.get(intel.ip) || [];
          const isOpen = openIP === intel.ip;
          return (
            <div key={intel.ip} className="threat-card">
              <div className="threat-header">
                <div>
                  <button
                    ref={el => { if (el) btnRefs.current.set(intel.ip, el); else btnRefs.current.delete(intel.ip); }}
                    className="threat-ip-btn"
                    onClick={() => setOpenIP(isOpen ? null : intel.ip)}
                    title={linked.length > 0 ? `${linked.length} linked incidents` : 'No linked incidents'}
                  >
                    {intel.ip}
                    {linked.length > 0 && (
                      <span className="threat-ip-badge">{linked.length}</span>
                    )}
                  </button>
                </div>
                <span className={`risk-badge risk-${(intel.risk_score ?? 0) >= 75 ? 'high' : (intel.risk_score ?? 0) >= 50 ? 'medium' : 'low'}`}>
                  {intel.risk_score ?? 'N/A'}
                </span>
              </div>
              <div className="threat-details">
                <span className="threat-country">
                  {intel.city || intel.location?.city || intel.country || 'N/A'}
                  {(intel.location?.country || intel.country) && (intel.city || intel.location?.city) ? ', ' : ''}
                  {intel.location?.country || intel.country || ''}
                </span>
                <span className="threat-isp">{intel.isp || 'N/A'}</span>
              </div>
              <div className="threat-flags">
                {intel.is_tor_node && <span className="threat-flag">TOR</span>}
                {intel.is_vpn && <span className="threat-flag vpn">VPN</span>}
                {intel.is_proxy && <span className="threat-flag proxy">Proxy</span>}
                {intel.is_datacenter && <span className="threat-flag dc">DC</span>}
              </div>
              <div className="threat-stats">
                <span>{intel.total_reports ?? 0} reports</span>
                <span>{intel.num_distinct_users ?? 0} users</span>
              </div>
            </div>
          );
        })}
      </div>

      <div className="threat-pagination">
        <button className="pagination-btn" onClick={() => setThreatPage(Math.max(1, threatPage - 1))} disabled={threatPage === 1}>Prev</button>
        <span className="pagination-page">{threatPage} / {threatTotalPages}</span>
        <button className="pagination-btn" onClick={() => setThreatPage(Math.min(threatTotalPages, threatPage + 1))} disabled={threatPage === threatTotalPages}>Next</button>
      </div>

      {/* Drawer rendered via portal so it's never clipped by the nav bar stacking context */}
      {drawerIntel && createPortal(
        <div className="iid-overlay" onClick={() => setDrawerIntel(null)}>
          <div className="iid-drawer" onClick={e => e.stopPropagation()}>
            <div className="iid-header">
              <div className="iid-header-top">
                <div className="iid-ip-row">
                  <span className="iid-ip">{drawerIntel.ip}</span>
                  {(drawerIntel as { status?: string }).status === 'Blocked' && (
                    <span className="tsr-blocked">Blocked</span>
                  )}
                  <span className={`risk-badge risk-${(drawerIntel.risk_score ?? 0) >= 75 ? 'high' : (drawerIntel.risk_score ?? 0) >= 50 ? 'medium' : 'low'}`} style={{ fontSize: '12px' }}>
                    Risk {drawerIntel.risk_score ?? 'N/A'}
                  </span>
                </div>
                <button className="iid-close" onClick={() => setDrawerIntel(null)} title="Close">
                  <X size={18} />
                </button>
              </div>
              <div className="iid-meta">
                {drawerIntel.isp && (
                  <span className="iid-meta-chip"><Building2 size={12} />{drawerIntel.isp}</span>
                )}
                {(drawerIntel.location?.city || drawerIntel.city) && (
                  <span className="iid-meta-chip">
                    <MapPin size={12} />
                    {drawerIntel.location?.city || drawerIntel.city}
                    {(drawerIntel.location?.country || drawerIntel.country) ? `, ${drawerIntel.location?.country || drawerIntel.country}` : ''}
                  </span>
                )}
                {drawerIntel.threat_type && (
                  <span className="iid-meta-chip"><Shield size={12} />{drawerIntel.threat_type}</span>
                )}
              </div>
              <div className="iid-count-bar">
                <span className="iid-count">{drawerIncidents.length} linked incident{drawerIncidents.length !== 1 ? 's' : ''}</span>
              </div>
            </div>

            <div className="iid-table-wrap">
              {drawerIncidents.length === 0 ? (
                <div className="iid-empty">No incidents linked to this IP in the current filter</div>
              ) : (
                <table className="iid-table" style={{ tableLayout: 'fixed', width: colWidths.reduce((a, b) => a + b, 0) + 'px', minWidth: '100%' }}>
                  <colgroup>
                    {colWidths.map((w, i) => <col key={i} style={{ width: w + 'px' }} />)}
                  </colgroup>
                  <thead>
                    <tr>
                      {COL_HEADERS.map((label, i) => (
                        <th key={i} style={{ width: colWidths[i] + 'px', position: 'relative', userSelect: 'none' }}>
                          {label}
                          <span
                            className="iid-col-resize-handle"
                            onMouseDown={e => startResize(e, i)}
                            title="Drag to resize"
                          />
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {drawerIncidents.map(inc => (
                      <tr key={inc._id} className="iid-row">
                        <td className="iid-td-id">
                          <button
                            className="iid-id-btn"
                            onClick={() => { onIncidentClick(inc); setDrawerIntel(null); }}
                            title="View full incident details"
                          >
                            #{inc.incident_id || inc._id?.slice(-5)}
                          </button>
                        </td>
                        <td className="iid-td-sev">
                          <span className="iid-sev-badge" style={{ background: `${SEV_COLORS[inc.severity || 'low']}22`, color: SEV_COLORS[inc.severity || 'low'], border: `1px solid ${SEV_COLORS[inc.severity || 'low']}44` }}>
                            {inc.severity || 'low'}
                          </span>
                        </td>
                        <td className="iid-td-label">{inc.label || 'Unknown'}</td>
                        <td className="iid-td-status">
                          {inc.status === 'closed' ? (
                            <span className="status-badge status-closed">Closed</span>
                          ) : (
                            <select
                              className={`status-select status-${inc.status || 'new'}`}
                              value={inc.status || 'new'}
                              onChange={e => handleStatusSelect(inc, e.target.value)}
                            >
                              <option value="new">New</option>
                              <option value="active">Active</option>
                              <option value="resolved">Resolved</option>
                            </select>
                          )}
                        </td>
                        <td className="iid-td-assignee">
                          {inc.status === 'closed' ? (
                            <span className="proxy-assignee-badge">AI_SIEM_PROXY</span>
                          ) : (
                            <select
                              className="assignee-select"
                              value={inc.assigned_to ?? ''}
                              onChange={e => onAssigneeChange(String(inc._id), e.target.value)}
                            >
                              <option value="">Unassigned</option>
                              {ASSIGNEE_OPTIONS.map(a => (
                                <option key={a} value={a}>{a}</option>
                              ))}
                            </select>
                          )}
                        </td>
                        <td className="iid-td-time">
                          {inc.timestamp ? new Date(inc.timestamp).toLocaleString('en-US', DATE_FMT) : '-'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      , document.body)}

      {/* Fixed-position card popup rendered via portal — never clipped by grid stacking */}
      {openIP && popupPos && (() => {
        const intel = threatIntel.find(t => t.ip === openIP);
        if (!intel) return null;
        const linked = ipIncidentMap.get(intel.ip) || [];
        if (!linked.length) return null;
        return createPortal(
          <div
            ref={popupRef}
            className="threat-ip-popup"
            style={{ position: 'fixed', top: popupPos.top, left: popupPos.left, zIndex: 99999 }}
          >
            <div className="threat-ip-popup-title">
              Linked Incidents ({linked.length})
              {linked.length > 5 && (
                <button className="tip-view-all-btn" onClick={() => { openDrawer(intel); }}>
                  View all <ExternalLink size={10} />
                </button>
              )}
            </div>
            <div className="threat-ip-popup-list">
              {linked.slice(0, 5).map(inc => (
                <button
                  key={inc._id}
                  className="threat-incident-row"
                  onClick={() => { onIncidentClick(inc); setOpenIP(null); }}
                >
                  <span className="tir-id">#{inc.incident_id || inc._id?.slice(-5)}</span>
                  <span className="tir-sev" style={{ background: SEV_COLORS[inc.severity || 'low'] }} />
                  <span className="tir-label">{inc.label || 'Unknown'}</span>
                  <span className="tir-role">{inc.source_ip === intel.ip ? 'SRC' : 'DST'}</span>
                  <span className="tir-time">{inc.timestamp ? new Date(inc.timestamp).toLocaleString('en-US', DATE_FMT) : '-'}</span>
                </button>
              ))}
              {linked.length > 5 && (
                <button className="tip-view-all-row" onClick={() => openDrawer(intel)}>
                  <ExternalLink size={11} /> View all {linked.length} incidents
                </button>
              )}
            </div>
          </div>,
          document.body
        );
      })()}
    </section>
  );
}
import { useMemo, useState, useRef, useEffect, useCallback } from 'react';
import { Search, ChevronUp, ChevronDown, Server, X, Columns } from 'lucide-react';
import type { Incident } from '../services/api';

interface IncidentsTableProps {
  incidents: Incident[];
  onIPClick: (ip: string, incident: Incident) => void;
  onIncidentClick?: (incident: Incident) => void;
  onStatusChange?: (incidentId: string, status: string) => void;
  onAssigneeChange?: (incidentId: string, assignedTo: string) => void;
  onManageIncident?: (incident: Incident, status: 'resolved') => void;
}

const LABEL_COLORS: Record<string, string> = {
  'Brute Force': '#ff6b6b',
  'Impossible Travel': '#ffa94d',
  'Data Exfiltration': '#ffd43b',
  'Port Scan': '#69db7c',
  'After Hours': '#74c0fc',
  'Beaconing': '#da77f2',
  'Normal': '#808080',
};

function deriveSeverity(riskScore: number): string {
  if (riskScore >= 75) return 'critical';
  if (riskScore >= 50) return 'high';
  if (riskScore >= 30) return 'medium';
  return 'low';
}

function formatBytes(bytes: number): string {
  if (bytes >= 1000000) return `${(bytes / 1000000).toFixed(1)}MB`;
  if (bytes >= 1000) return `${(bytes / 1000).toFixed(1)}KB`;
  return `${bytes}B`;
}

const PAGE_SIZE_OPTIONS = [5, 10, 25, 50, 100];

export function IncidentsTable({ incidents, onIPClick, onIncidentClick, onStatusChange, onAssigneeChange, onManageIncident }: IncidentsTableProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState<string[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string[]>([]);
  const [assignedToFilter, setAssignedToFilter] = useState<string[]>([]);
  const [showStatusDropdown, setShowStatusDropdown] = useState(false);
  const [showSeverityDropdown, setShowSeverityDropdown] = useState(false);
  const [showAssigneeDropdown, setShowAssigneeDropdown] = useState(false);
  const [showColumnPicker, setShowColumnPicker] = useState(false);
  const [sortField, setSortField] = useState<keyof Incident>('priority_score');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  // Track pending assignee edits per incident id before saving
  const [pendingAssignee, setPendingAssignee] = useState<Record<string, string>>({});

  const statusRef = useRef<HTMLDivElement>(null);
  const severityRef = useRef<HTMLDivElement>(null);
  const assigneeRef = useRef<HTMLDivElement>(null);
  const columnPickerRef = useRef<HTMLDivElement>(null);
  const dragColRef = useRef<number | null>(null);
  const resizeRef = useRef<{ key: string; startX: number; startW: number } | null>(null);

  const STATUS_OPTIONS = ['new', 'active', 'resolved', 'closed'];  // closed = AI_SIEM_PROXY only, filterable
  const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'informational'];
  const ASSIGNEE_OPTIONS = ['', 'Sahil', 'Aabaan', 'Tyler', 'Johnny Silverhand', 'Basma'];

  const ALL_COLUMNS: { key: keyof Incident | 'location'; label: string; width: string }[] = [
    { key: 'incident_id',              label: 'Incident ID',    width: '160px' },
    { key: 'timestamp',                label: 'Created Time',   width: '160px' },
    { key: 'updated_at',               label: 'Last Updated',   width: '160px' },
    { key: 'severity',                 label: 'Severity',       width: '100px' },
    { key: 'status',                   label: 'Status',         width: '100px' },
    { key: 'priority_score',           label: 'Priority',       width: '90px'  },
    { key: 'anomaly_score',            label: 'Risk',           width: '90px'  },
    { key: 'label',                    label: 'Attack Type',    width: '130px' },
    { key: 'source_ip',                label: 'Source IP',      width: '130px' },
    { key: 'dest_ip',                  label: 'Dest IP',        width: '130px' },
    { key: 'location',                 label: 'Location',       width: '140px' },
    { key: 'assigned_to',              label: 'Assigned To',    width: '140px' },
    { key: 'user',                     label: 'User',           width: '100px' },
    { key: 'privilege',                label: 'Privilege',      width: '100px' },
    { key: 'failed_login_count_1min',  label: 'Failed Logins',  width: '110px' },
    { key: 'bytes_out_sum_10min',      label: 'Bytes Out',      width: '100px' },
    { key: 'threat_flags',             label: 'Flags',          width: '70px'  },
  ];

  // Visible columns (keys) — stored as ordered array
  const [visibleCols, setVisibleCols] = useState<string[]>(
    ALL_COLUMNS.map(c => c.key as string)
  );

  // Per-column widths keyed by column key
  const [colWidths, setColWidths] = useState<Record<string, number>>(() =>
    Object.fromEntries(ALL_COLUMNS.map(c => [c.key as string, parseInt(c.width)]))
  );

  const startResize = useCallback((e: React.MouseEvent, colKey: string) => {
    e.preventDefault();
    e.stopPropagation();
    resizeRef.current = { key: colKey, startX: e.clientX, startW: colWidths[colKey] };
    const onMove = (ev: MouseEvent) => {
      if (!resizeRef.current) return;
      const { key, startX, startW } = resizeRef.current;
      const newW = Math.max(60, startW + ev.clientX - startX);
      setColWidths(prev => ({ ...prev, [key]: newW }));
    };
    const onUp = () => {
      resizeRef.current = null;
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  }, [colWidths]);

  // Ordered columns derived from visibleCols
  const tableColumns = useMemo(() =>
    visibleCols
      .map(k => ALL_COLUMNS.find(c => (c.key as string) === k))
      .filter(Boolean) as typeof ALL_COLUMNS,
    [visibleCols]
  );

  // Close dropdowns on outside click
  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (statusRef.current && !statusRef.current.contains(e.target as Node)) setShowStatusDropdown(false);
      if (severityRef.current && !severityRef.current.contains(e.target as Node)) setShowSeverityDropdown(false);
      if (assigneeRef.current && !assigneeRef.current.contains(e.target as Node)) setShowAssigneeDropdown(false);
      if (columnPickerRef.current && !columnPickerRef.current.contains(e.target as Node)) setShowColumnPicker(false);
    }
    document.addEventListener('mousedown', handleClick);
    return () => document.removeEventListener('mousedown', handleClick);
  }, []);

  const DATE_FMT: Intl.DateTimeFormatOptions = {
    month: '2-digit', day: '2-digit', year: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: true,
  };
  const formatDateTime = (ts: string | undefined) =>
    ts ? new Date(ts).toLocaleString('en-US', DATE_FMT) : '-';

  // Assignee: save immediately on select change (blur-style)
  const handleAssigneeChange = useCallback((incidentId: string, value: string) => {
    setPendingAssignee(p => ({ ...p, [incidentId]: value }));
    onAssigneeChange?.(incidentId, value);
  }, [onAssigneeChange]);

  // Drag-to-reorder columns
  const handleColDragStart = (idx: number) => { dragColRef.current = idx; };
  const handleColDragOver = (e: React.DragEvent, idx: number) => {
    e.preventDefault();
    const from = dragColRef.current;
    if (from === null || from === idx) return;
    setVisibleCols(cols => {
      const next = [...cols];
      const [moved] = next.splice(from, 1);
      next.splice(idx, 0, moved);
      dragColRef.current = idx;
      return next;
    });
  };

  const filteredAndSortedIncidents = useMemo(() => {
    let result = [...incidents];

    // Search by Incident ID or Assigned To only
    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      result = result.filter(inc =>
        String(inc.incident_id || '').toLowerCase().includes(term) ||
        String(inc.assigned_to || '').toLowerCase().includes(term)
      );
    }

    // Status multi-select filter
    if (statusFilter.length > 0) {
      result = result.filter(inc => statusFilter.includes((inc.status || 'new').toLowerCase()));
    }

    // Severity multi-select filter
    if (severityFilter.length > 0) {
      result = result.filter(inc => {
        const sev = inc.severity || deriveSeverity(inc.anomaly_score ?? 0);
        return severityFilter.includes(sev.toLowerCase());
      });
    }

    // Assigned To multi-select filter
    if (assignedToFilter.length > 0) {
      result = result.filter(inc =>
        assignedToFilter.includes(inc.assigned_to || 'Unassigned')
      );
    }

const getLocationSortValue = (inc: Incident) => {
      const city = inc.ip_location?.city || inc.ip_city || '';
      const country = inc.ip_location?.country || inc.ip_country || '';
      return `${city} ${country}`.toLowerCase();
    };

    result.sort((a, b) => {
      let aVal: string | number | boolean | undefined;
      let bVal: string | number | boolean | undefined;
      
      if (sortField === 'ip_country') {
        aVal = getLocationSortValue(a);
        bVal = getLocationSortValue(b);
      } else {
        const rawA = a[sortField];
        const rawB = b[sortField];
        aVal = typeof rawA === 'object' ? JSON.stringify(rawA) : rawA;
        bVal = typeof rawB === 'object' ? JSON.stringify(rawB) : rawB;
      }
      
      if (aVal === undefined || aVal === null || aVal === '') aVal = '';
      if (bVal === undefined || bVal === null || bVal === '') bVal = '';
      
      if (typeof aVal === 'number' && typeof bVal === 'number') {
        return sortDirection === 'asc' ? aVal - bVal : bVal - aVal;
      }
      const aStr = String(aVal);
      const bStr = String(bVal);
      return sortDirection === 'asc'
        ? aStr.localeCompare(bStr)
        : bStr.localeCompare(aStr);
    });

    return result;
  }, [incidents, searchTerm, statusFilter, severityFilter, assignedToFilter, sortField, sortDirection]);

  const totalPages = Math.ceil(filteredAndSortedIncidents.length / pageSize);
  const paginatedIncidents = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredAndSortedIncidents.slice(start, start + pageSize);
  }, [filteredAndSortedIncidents, currentPage, pageSize]);

  const handleSort = (field: keyof Incident) => {
    const sortKey = field === 'ip_country' ? 'ip_country' : field;
    if (sortField === sortKey) {
      setSortDirection(d => d === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('desc');
    }
  };

  const renderSeverityBadge = (severity: string | undefined, anomalyScore: number) => {
    const sev = severity || deriveSeverity(anomalyScore);
    return (
      <span className={`severity-badge severity-${sev}`}>
        {sev}
      </span>
    );
  };

  return (
    <section className="incidents-section">
      <div className="incidents-header">
        <h3 className="section-title">
          <Server size={18} />
          Security Incidents
        </h3>

        <div className="incidents-controls">
          {/* Search: Incident ID or Assigned To */}
          <div className="search-box">
            <Search size={16} />
            <input
              type="text"
              placeholder="Search by Incident ID or Assigned To..."
              value={searchTerm}
              onChange={(e) => { setSearchTerm(e.target.value); setCurrentPage(1); }}
            />
            {searchTerm && (
              <button className="search-clear" onClick={() => setSearchTerm('')}>
                <X size={12} />
              </button>
            )}
          </div>

          {/* Status filter pill */}
          <div className="filter-pill-wrapper" ref={statusRef}>
            <button
              className={`filter-pill ${statusFilter.length > 0 ? 'filter-pill-active' : ''}`}
              onClick={() => setShowStatusDropdown(v => !v)}
            >
              Status: {statusFilter.length > 0 ? `${statusFilter.length} selected` : 'All'}
              <ChevronDown size={12} />
            </button>
            {showStatusDropdown && (
              <div className="filter-pill-dropdown">
                <div className="filter-pill-dropdown-title">Status</div>
                <label className="filter-checkbox-row select-all-row">
                  <input
                    type="checkbox"
                    checked={statusFilter.length === STATUS_OPTIONS.length}
                    onChange={(e) => {
                      setStatusFilter(e.target.checked ? [...STATUS_OPTIONS] : []);
                      setCurrentPage(1);
                    }}
                  />
                  Select all
                </label>
                {STATUS_OPTIONS.map(s => (
                  <label key={s} className="filter-checkbox-row">
                    <input
                      type="checkbox"
                      checked={statusFilter.includes(s)}
                      onChange={(e) => {
                        setStatusFilter(f => e.target.checked ? [...f, s] : f.filter(x => x !== s));
                        setCurrentPage(1);
                      }}
                    />
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </label>
                ))}
                <div className="filter-pill-actions">
                  <button onClick={() => { setStatusFilter([]); setShowStatusDropdown(false); setCurrentPage(1); }}>Cancel</button>
                  <button className="pill-ok" onClick={() => setShowStatusDropdown(false)}>OK</button>
                </div>
              </div>
            )}
          </div>

          {/* Severity filter pill */}
          <div className="filter-pill-wrapper" ref={severityRef}>
            <button
              className={`filter-pill ${severityFilter.length > 0 ? 'filter-pill-active' : ''}`}
              onClick={() => setShowSeverityDropdown(v => !v)}
            >
              Severity: {severityFilter.length > 0 ? `${severityFilter.length} selected` : 'All'}
              <ChevronDown size={12} />
            </button>
            {showSeverityDropdown && (
              <div className="filter-pill-dropdown">
                <div className="filter-pill-dropdown-title">Severity</div>
                <label className="filter-checkbox-row select-all-row">
                  <input
                    type="checkbox"
                    checked={severityFilter.length === SEVERITY_OPTIONS.length}
                    onChange={(e) => {
                      setSeverityFilter(e.target.checked ? [...SEVERITY_OPTIONS] : []);
                      setCurrentPage(1);
                    }}
                  />
                  Select all
                </label>
                {SEVERITY_OPTIONS.map(s => (
                  <label key={s} className="filter-checkbox-row">
                    <input
                      type="checkbox"
                      checked={severityFilter.includes(s)}
                      onChange={(e) => {
                        setSeverityFilter(f => e.target.checked ? [...f, s] : f.filter(x => x !== s));
                        setCurrentPage(1);
                      }}
                    />
                    <span className={`sev-dot sev-dot-${s}`} />
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </label>
                ))}
                <div className="filter-pill-actions">
                  <button onClick={() => { setSeverityFilter([]); setShowSeverityDropdown(false); setCurrentPage(1); }}>Cancel</button>
                  <button className="pill-ok" onClick={() => setShowSeverityDropdown(false)}>OK</button>
                </div>
              </div>
            )}
          </div>

          {/* Assigned To filter pill */}
          <div className="filter-pill-wrapper" ref={assigneeRef}>
            <button
              className={`filter-pill ${assignedToFilter.length > 0 ? 'filter-pill-active' : ''}`}
              onClick={() => setShowAssigneeDropdown(v => !v)}
            >
              Assigned To: {assignedToFilter.length > 0 ? `${assignedToFilter.length} selected` : 'All'}
              <ChevronDown size={12} />
            </button>
            {showAssigneeDropdown && (
              <div className="filter-pill-dropdown">
                <div className="filter-pill-dropdown-title">Assigned To</div>
                <label className="filter-checkbox-row select-all-row">
                  <input
                    type="checkbox"
                    checked={assignedToFilter.length === ASSIGNEE_OPTIONS.filter(a => a).length + 1}
                    onChange={(e) => {
                      const all = ['Unassigned', ...ASSIGNEE_OPTIONS.filter(a => a)];
                      setAssignedToFilter(e.target.checked ? all : []);
                      setCurrentPage(1);
                    }}
                  />
                  Select all
                </label>
                <label className="filter-checkbox-row">
                  <input
                    type="checkbox"
                    checked={assignedToFilter.includes('Unassigned')}
                    onChange={(e) => {
                      setAssignedToFilter(f => e.target.checked ? [...f, 'Unassigned'] : f.filter(x => x !== 'Unassigned'));
                      setCurrentPage(1);
                    }}
                  />
                  Unassigned
                </label>
                {ASSIGNEE_OPTIONS.filter(a => a).map(a => (
                  <label key={a} className="filter-checkbox-row">
                    <input
                      type="checkbox"
                      checked={assignedToFilter.includes(a)}
                      onChange={(e) => {
                        setAssignedToFilter(f => e.target.checked ? [...f, a] : f.filter(x => x !== a));
                        setCurrentPage(1);
                      }}
                    />
                    {a}
                  </label>
                ))}
                <div className="filter-pill-actions">
                  <button onClick={() => { setAssignedToFilter([]); setShowAssigneeDropdown(false); setCurrentPage(1); }}>Cancel</button>
                  <button className="pill-ok" onClick={() => setShowAssigneeDropdown(false)}>OK</button>
                </div>
              </div>
            )}
          </div>

          {/* Column picker */}
          <div className="filter-pill-wrapper" ref={columnPickerRef}>
            <button
              className={`filter-pill ${showColumnPicker ? 'filter-pill-active' : ''}`}
              onClick={() => setShowColumnPicker(v => !v)}
              title="Choose columns"
            >
              <Columns size={13} />
              Columns
              <ChevronDown size={12} />
            </button>
            {showColumnPicker && (
              <div className="filter-pill-dropdown column-picker-dropdown">
                <div className="filter-pill-dropdown-title">Drag to reorder · toggle to show/hide</div>
                {ALL_COLUMNS.map((col) => (
                  <div
                    key={col.key as string}
                    className="col-picker-row"
                    draggable
                    onDragStart={() => handleColDragStart(visibleCols.indexOf(col.key as string))}
                    onDragOver={(e) => handleColDragOver(e, visibleCols.indexOf(col.key as string))}
                  >
                    <span className="col-drag-handle">⠿</span>
                    <label className="filter-checkbox-row" style={{ flex: 1, padding: '0' }}>
                      <input
                        type="checkbox"
                        checked={visibleCols.includes(col.key as string)}
                        onChange={(e) => {
                          if (e.target.checked) {
                            setVisibleCols(v => {
                              const insertAt = ALL_COLUMNS.findIndex(c => (c.key as string) === (col.key as string));
                              const next = [...v];
                              // insert at original position approximately
                              const before = ALL_COLUMNS.slice(0, insertAt).map(c => c.key as string).filter(k => next.includes(k));
                              next.splice(before.length, 0, col.key as string);
                              return next;
                            });
                          } else {
                            setVisibleCols(v => v.filter(k => k !== (col.key as string)));
                          }
                        }}
                      />
                      {col.label}
                    </label>
                  </div>
                ))}
                <div className="filter-pill-actions">
                  <button onClick={() => setVisibleCols(ALL_COLUMNS.map(c => c.key as string))}>Reset</button>
                  <button className="pill-ok" onClick={() => setShowColumnPicker(false)}>Done</button>
                </div>
              </div>
            )}
          </div>
          {(statusFilter.length > 0 || severityFilter.length > 0 || assignedToFilter.length > 0 || searchTerm) && (
            <button
              className="clear-filters-btn"
              onClick={() => {
                setSearchTerm('');
                setStatusFilter([]);
                setSeverityFilter([]);
                setAssignedToFilter([]);
                setCurrentPage(1);
              }}
            >
              <X size={12} /> Clear all
            </button>
          )}
        </div>
      </div>

      <div className="table-wrapper">
        <table className="incidents-table" style={{ tableLayout: 'fixed' }}>
          <colgroup>
            {tableColumns.map(col => (
              <col key={col.key as string} style={{ width: colWidths[col.key as string] }} />
            ))}
          </colgroup>
          <thead className='table-header'>
            <tr>
              {tableColumns.map(col => (
                <th
                  key={col.key as string}
                  style={{ position: 'relative', width: colWidths[col.key as string] }}
                  onClick={() => col.key !== 'location' && handleSort(col.key as keyof Incident)}
                  className={sortField === col.key ? 'sorted' : ''}
                  draggable
                  onDragStart={() => handleColDragStart(visibleCols.indexOf(col.key as string))}
                  onDragOver={(e) => handleColDragOver(e, visibleCols.indexOf(col.key as string))}
                >
                  {col.label}
                  {sortField === col.key && (
                    sortDirection === 'asc' ? <ChevronUp size={14} /> : <ChevronDown size={14} />
                  )}
                  <span
                    className="col-resize-handle"
                    onMouseDown={(e) => startResize(e, col.key as string)}
                  />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {paginatedIncidents.map((incident) => (
              <tr key={incident._id || incident.incident_id} className={`severity-row-${incident.severity || 'low'}`}>
                {tableColumns.map(col => {
                  const k = col.key as string;
                  if (k === 'incident_id') return (
                    <td key={k} className="incident-id-cell">
                      <button className="incident-id-btn" onClick={() => onIncidentClick?.(incident)} title="View incident details">
                        {incident.incident_id || '-'}
                      </button>
                    </td>
                  );
                  if (k === 'timestamp') return (
                    <td key={k} className="datetime-cell">{formatDateTime(incident.timestamp)}</td>
                  );
                  if (k === 'updated_at') return (
                    <td key={k} className="datetime-cell">{formatDateTime(incident.updated_at)}</td>
                  );
                  if (k === 'severity') return (
                    <td key={k}>{renderSeverityBadge(incident.severity, incident.anomaly_score)}</td>
                  );
                  if (k === 'status') return (
                    <td key={k}>
                      {incident.status === 'closed' ? (
                        // Closed = AI_SIEM_PROXY only, read-only
                        <span className="status-badge status-closed">Closed</span>
                      ) : (
                        <select
                          className={`status-select status-${incident.status || 'new'}`}
                          value={incident.status || 'new'}
                          onChange={(e) => {
                            const newStatus = e.target.value;
                            if (newStatus === 'active' && !incident.assigned_to) {
                              alert('Assign the incident to someone before setting it to Active.');
                              return;
                            }
                            if (newStatus === 'resolved') {
                              onManageIncident?.(incident, 'resolved');
                            } else {
                              onStatusChange?.(String(incident._id), newStatus);
                            }
                          }}
                        >
                          <option value="new">New</option>
                          <option value="active">Active</option>
                          <option value="resolved">Resolved</option>
                        </select>
                      )}
                    </td>
                  );
                  if (k === 'priority_score') return (
                    <td key={k}>
                      <span className={`priority-badge priority-${incident.priority_score >= 80 ? 'high' : incident.priority_score >= 50 ? 'medium' : 'low'}`}>
                        {incident.priority_score ?? 'N/A'}
                      </span>
                    </td>
                  );
                  if (k === 'anomaly_score') return (
                    <td key={k}>
                      <div className="risk-bar">
                        <div className="risk-fill" style={{ width: `${incident.anomaly_score}%`, background: incident.anomaly_score >= 75 ? '#ff4d6d' : incident.anomaly_score >= 50 ? '#ffd166' : '#06d6a0' }} />
                        <span className="risk-value">{incident.anomaly_score ?? 'N/A'}</span>
                      </div>
                    </td>
                  );
                  if (k === 'label') return (
                    <td key={k}><span className="attack-badge" style={{ color: LABEL_COLORS[incident.label] || '#868e96' }}>{incident.label || 'Unknown'}</span></td>
                  );
                  if (k === 'source_ip') return (
                    <td key={k} className="ip-cell ip-clickable" onClick={() => onIPClick(incident.source_ip || '', incident)}>{incident.source_ip || 'N/A'}</td>
                  );
                  if (k === 'dest_ip') return (
                    <td key={k} className="ip-cell ip-clickable" onClick={() => onIPClick(incident.dest_ip || '', incident)}>{incident.dest_ip || 'N/A'}</td>
                  );
                  if (k === 'location') return (
                    <td key={k}>{(() => {
                      const city = incident.ip_location?.city || incident.ip_city;
                      const country = incident.ip_location?.country || incident.ip_country;
                      return city || country ? `${city || ''}${city && country ? ', ' : ''}${country || ''}` : '-';
                    })()}</td>
                  );
                  if (k === 'assigned_to') return (
                    <td key={k}>
                      {incident.status === 'closed' ? (
                        <span className="proxy-assignee-badge">AI_SIEM_PROXY</span>
                      ) : (
                        <select
                          className="assignee-select"
                          value={pendingAssignee[incident._id || ''] ?? incident.assigned_to ?? ''}
                          onChange={(e) => handleAssigneeChange(incident._id || '', e.target.value)}
                        >
                          <option value="">Unassigned</option>
                          {ASSIGNEE_OPTIONS.filter(a => a).map(a => (
                            <option key={a} value={a}>{a}</option>
                          ))}
                        </select>
                      )}
                    </td>
                  );
                  if (k === 'user') return (<td key={k}>{incident.user || 'N/A'}</td>);
                  if (k === 'privilege') return (
                    <td key={k}>
                      <span className={`privilege-badge privilege-${(incident.privilege || 'unknown').toLowerCase()}`}>
                        {incident.privilege || 'Unknown'}
                      </span>
                    </td>
                  );
                  if (k === 'failed_login_count_1min') return (<td key={k} className="number-cell">{incident.failed_login_count_1min ?? 0}</td>);
                  if (k === 'bytes_out_sum_10min') return (<td key={k} className="number-cell">{formatBytes(incident.bytes_out_sum_10min ?? 0)}</td>);
                  if (k === 'threat_flags') return (<td key={k} className="number-cell">{incident.threat_flags ?? 0}</td>);
                  return <td key={k}>-</td>;
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="table-footer">
        <div className="pagination-info">
          <span className="page-size-selector">
            Rows per page:
            <select
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setCurrentPage(1);
              }}
            >
              {PAGE_SIZE_OPTIONS.map(size => (
                <option key={size} value={size}>{size}</option>
              ))}
            </select>
          </span>
          <span className="pagination-count">
            Showing {((currentPage - 1) * pageSize) + 1}-{Math.min(currentPage * pageSize, filteredAndSortedIncidents.length)} of {filteredAndSortedIncidents.length}
          </span>
        </div>
        <div className="pagination-controls">
          <button
            className="pagination-btn"
            onClick={() => setCurrentPage(1)}
            disabled={currentPage === 1}
          >
            First
          </button>
          <button
            className="pagination-btn"
            onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
            disabled={currentPage === 1}
          >
            Prev
          </button>
          <span className="pagination-page">
            Page {currentPage} of {totalPages || 1}
          </span>
          <button
            className="pagination-btn"
            onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
            disabled={currentPage === totalPages}
          >
            Next
          </button>
          <button
            className="pagination-btn"
            onClick={() => setCurrentPage(totalPages)}
            disabled={currentPage === totalPages}
          >
            Last
          </button>
        </div>
      </div>
    </section>
  );
}

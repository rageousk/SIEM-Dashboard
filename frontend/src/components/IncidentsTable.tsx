import { useMemo, useState } from 'react';
import { Search, Filter, ChevronUp, ChevronDown, Server } from 'lucide-react';
import type { Incident } from '../services/api';

interface IncidentsTableProps {
  incidents: Incident[];
  onIPClick: (ip: string, incident: Incident) => void;
  onStatusChange?: (incidentId: string, status: string) => void;
  onAssigneeChange?: (incidentId: string, assignedTo: string) => void;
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

export function IncidentsTable({ incidents, onIPClick, onStatusChange, onAssigneeChange }: IncidentsTableProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [sortField, setSortField] = useState<keyof Incident>('priority_score');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');
  const [showFilters, setShowFilters] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const tableColumns: { key: keyof Incident; label: string; width?: string }[] = [
    { key: 'incident_id', label: 'Incident ID', width: '180px' },
    { key: 'timestamp', label: 'Date', width: '120px' },
    { key: 'hour_of_day', label: 'Time', width: '80px' },
    { key: 'severity', label: 'Severity', width: '100px' },
    { key: 'status', label: 'Status', width: '90px' },
    { key: 'priority_score', label: 'Priority', width: '90px' },
    { key: 'anomaly_score', label: 'Risk', width: '80px' },
    { key: 'label', label: 'Attack Type', width: '120px' },
    { key: 'source_ip', label: 'Source IP', width: '130px' },
    { key: 'ip_country', label: 'Location', width: '100px' },
    { key: 'assigned_to', label: 'Assigned To', width: '110px' },
    { key: 'user', label: 'User', width: '100px' },
    { key: 'privilege', label: 'Privilege', width: '100px' },
    { key: 'failed_login_count_1min', label: 'Failed Logins', width: '110px' },
    { key: 'bytes_out_sum_10min', label: 'Bytes Out', width: '100px' },
    { key: 'threat_flags', label: 'Flags', width: '70px' },
  ];

  const filteredAndSortedIncidents = useMemo(() => {
    let result = [...incidents];

    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      result = result.filter(inc =>
        Object.values(inc).some(v =>
          String(v).toLowerCase().includes(term)
        )
      );
    }

Object.entries(filters).forEach(([key, value]) => {
      if (value) {
        if (key === 'timestamp') {
          result = result.filter(inc => {
            const dateStr = inc.timestamp ? new Date(inc.timestamp).toLocaleDateString() : '';
            return dateStr.includes(value.toLowerCase());
          });
        } else if (key === 'hour_of_day') {
          result = result.filter(inc => {
            const timeStr = inc.timestamp ? new Date(inc.timestamp).toLocaleTimeString() : '';
            return timeStr.includes(value);
          });
        } else if (key === 'ip_country') {
          result = result.filter(inc => {
            const city = inc.ip_location?.city || inc.ip_city;
            const country = inc.ip_location?.country || inc.ip_country;
            const combined = `${city || ''} ${country || ''}`.toLowerCase();
            return combined.includes(value.toLowerCase());
          });
        } else if (key === 'incident_id') {
          result = result.filter(inc =>
            String(inc._id || '').toLowerCase().includes(value.toLowerCase())
          );
        } else {
          result = result.filter(inc =>
            String(inc[key as keyof Incident] || '').toLowerCase().includes(value.toLowerCase())
          );
        }
      }
    });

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
  }, [incidents, searchTerm, filters, sortField, sortDirection]);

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
          <div className="search-box">
            <Search size={16} />
            <input
              type="text"
              placeholder="Search incidents..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
            />
          </div>
          <button
            className={`filter-toggle ${showFilters ? 'active' : ''}`}
            onClick={() => setShowFilters(!showFilters)}
          >
            <Filter size={16} />
            Filters
          </button>
        </div>
      </div>

      {showFilters && (
        <div className="filters-panel">
          {tableColumns.map(col => (
            <div key={col.key} className="filter-item">
              <label>{col.label}</label>
              <input
                type="text"
                placeholder={`Filter ${col.label}`}
                value={filters[col.key] || ''}
                onChange={(e) => setFilters(f => ({
                  ...f,
                  [col.key]: e.target.value
                }))}
              />
            </div>
          ))}
        </div>
      )}

      <div className="table-wrapper">
        <table className="incidents-table">
          <thead className='table-header' >
            <tr>
              {tableColumns.map(col => (
                <th
                  key={col.key}
                  style={{ width: col.width }}
                  onClick={() => handleSort(col.key)}
                  className={sortField === col.key ? 'sorted' : ''}
                >
                  {col.label}
                  {sortField === col.key && (
                    sortDirection === 'asc' ? <ChevronUp size={14} /> : <ChevronDown size={14} />
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {paginatedIncidents.map((incident, idx) => (
              <tr key={idx} className={`severity-row-${incident.severity || 'low'}`}>
                <td className="incident-id-cell">
                  {incident.incident_id || '-'}
                </td>
                <td className="datetime-cell">
                  {incident.timestamp 
                    ? new Date(incident.timestamp).toLocaleDateString() 
                    : '-'}
                </td>
                <td className="datetime-cell">
                  {incident.timestamp 
                    ? new Date(incident.timestamp).toLocaleTimeString() 
                    : '-'}
                </td>
                <td>{renderSeverityBadge(incident.severity, incident.anomaly_score)}</td>
                <td>
                  <select 
                    className={`status-select status-${incident.status || 'new'}`}
                    value={incident.status || 'new'}
                    onChange={(e) => {
                      console.log('Status change:', incident._id, e.target.value);
                      onStatusChange?.(String(incident._id), e.target.value);
                    }}
                  >
                    <option value="new">New</option>
                    <option value="active">Active</option>
                    <option value="resolved">Resolved</option>
                    <option value="closed">Closed</option>
                  </select>
                </td>
                <td>
                  <span className={`priority-badge priority-${incident.priority_score >= 80 ? 'high' : incident.priority_score >= 50 ? 'medium' : 'low'}`}>
                    {incident.priority_score ?? 'N/A'}
                  </span>
                </td>
                <td>
                  <div className="risk-bar">
                    <div
                      className="risk-fill"
                      style={{
                        width: `${incident.anomaly_score}%`,
                        background: incident.anomaly_score >= 75 ? '#ff4d6d' : incident.anomaly_score >= 50 ? '#ffd166' : '#06d6a0'
                      }}
                    />
                    <span className="risk-value">{incident.anomaly_score ?? 'N/A'}</span>
                  </div>
                </td>
                <td>
                  <span className="attack-badge" style={{ color: LABEL_COLORS[incident.label] || '#868e96' }}>
                    {incident.label || 'Unknown'}
                  </span>
                </td>
                <td
                  className="ip-cell ip-clickable"
                  onClick={() => onIPClick(incident.source_ip || '', incident)}
                >
                  {incident.source_ip || 'N/A'}
                </td>
                <td>
                  {(() => {
                    const city = incident.ip_location?.city || incident.ip_city;
                    const country = incident.ip_location?.country || incident.ip_country;
                    if (city || country) {
                      return `${city || ''}${city && country ? ', ' : ''}${country || ''}`;
                    }
                    return '-';
                  })()}
                </td>
                <td>
                  <select 
                    className="assignee-select"
                    value={incident.assigned_to || ''}
                    onChange={(e) => onAssigneeChange?.(incident._id || '', e.target.value)}
                  >
                    <option value="">Unassigned</option>
                    <option value="Sahil">Sahil</option>
                    <option value="Aabaan">Aabaan</option>
                    <option value="Tyler">Tyler</option>
                    <option value="Johnny Silverhand">Johnny Silverhand</option>
                    <option value="Basma">Basma</option>
                  </select>
                </td>
                <td>{incident.user || 'N/A'}</td>
                <td>
                  <span className={`privilege-badge privilege-${(incident.privilege || 'unknown').toLowerCase()}`}>
                    {incident.privilege || 'Unknown'}
                  </span>
                </td>
                <td className="number-cell">{incident.failed_login_count_1min ?? 0}</td>
                <td className="number-cell">{formatBytes(incident.bytes_out_sum_10min ?? 0)}</td>
                <td className="number-cell">{incident.threat_flags ?? 0}</td>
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

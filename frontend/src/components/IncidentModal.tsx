import { X, CheckCircle, XCircle } from 'lucide-react';
import type { Incident, IPInfo } from '../services/api';

interface IncidentModalProps {
  incident: Incident;
  ipInfo: IPInfo | null;
  onClose: () => void;
}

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

export function IncidentModal({ incident, ipInfo, onClose }: IncidentModalProps) {
  const severity = incident.severity || deriveSeverity(incident.anomaly_score ?? 0);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="incident-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-header">
          <h2>Incident Details</h2>
          <div className="modal-actions">
            <button className="block-ip-btn">
              Block IP
            </button>
            <button className="modal-close" onClick={onClose}>
              <X size={20} />
            </button>
          </div>
        </div>
        <div className="modal-body">
          <div className="modal-section">
            <h3>Incident Information</h3>
            <div className="detail-grid">
              <div className="detail-item">
                <label>Incident ID</label>
                <span className="detail-value mono">{incident.incident_id || 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Date & Time</label>
                <span className="detail-value">{incident.timestamp ? new Date(incident.timestamp).toLocaleString() : 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Severity</label>
                <span className={`severity-badge severity-${severity}`}>
                  {severity}
                </span>
              </div>
              <div className="detail-item">
                <label>Status</label>
                <span className={`status-badge status-${incident.status || 'new'}`}>
                  {incident.status || 'new'}
                </span>
              </div>
              <div className="detail-item">
                <label>Priority Score</label>
                <span className="detail-value">{incident.priority_score ?? 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Risk Score</label>
                <span className="detail-value">{incident.anomaly_score ?? 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Assigned To</label>
                <span className="detail-value">{incident.assigned_to || 'Unassigned'}</span>
              </div>
              <div className="detail-item">
                <label>Attack Type</label>
                <span className="attack-badge">{incident.label || 'Unknown'}</span>
              </div>
              <div className="detail-item">
                <label>Source IP</label>
                <span className="detail-value mono">{incident.source_ip || 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Location</label>
                <span className="detail-value">
                  {incident.ip_location?.city || incident.ip_city || 'N/A'}
                  {(incident.ip_location?.city || incident.ip_city) && (incident.ip_location?.country || incident.ip_country) ? ', ' : ''}
                  {incident.ip_location?.country || incident.ip_country || ''}
                </span>
              </div>
              <div className="detail-item">
                <label>Role</label>
                <span className="detail-value">{incident.role || 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>User</label>
                <span className="detail-value">{incident.user || 'N/A'}</span>
              </div>
              <div className="detail-item">
                <label>Privilege Level</label>
                <span className={`privilege-badge privilege-${(incident.privilege || 'unknown').toLowerCase()}`}>
                  {incident.privilege || 'Unknown'}
                </span>
              </div>
            </div>
          </div>

          <div className="modal-section">
            <h3>Behavioral Indicators</h3>
            <div className="detail-grid">
              <div className="detail-item">
                <label>Failed Logins (1min)</label>
                <span className="detail-value">{incident.failed_login_count_1min ?? 0}</span>
              </div>
              <div className="detail-item">
                <label>Bytes Out (10min)</label>
                <span className="detail-value">{formatBytes(incident.bytes_out_sum_10min ?? 0)}</span>
              </div>
              <div className="detail-item">
                <label>Connections (1min)</label>
                <span className="detail-value">{incident.connection_count_1min ?? 0}</span>
              </div>
              <div className="detail-item">
                <label>Travel Speed</label>
                <span className="detail-value">{incident.travel_speed_mph ?? 0} mph</span>
              </div>
              <div className="detail-item">
                <label>Hour of Day</label>
                <span className="detail-value">{incident.hour_of_day ?? 0}:00</span>
              </div>
              <div className="detail-item">
                <label>Threat Flags</label>
                <span className="detail-value">{incident.threat_flags ?? 0}</span>
              </div>
            </div>
          </div>

          <div className="modal-section">
            <h3>Detection Flags</h3>
            <div className="flags-grid">
              <div className={`flag-item ${incident.flag_brute_force ? 'flag-active' : ''}`}>
                <span className="flag-label">Brute Force</span>
                {incident.flag_brute_force ? <CheckCircle size={16} className="flag-icon active" /> : <XCircle size={16} className="flag-icon inactive" />}
              </div>
              <div className={`flag-item ${incident.flag_impossible_travel ? 'flag-active' : ''}`}>
                <span className="flag-label">Impossible Travel</span>
                {incident.flag_impossible_travel ? <CheckCircle size={16} className="flag-icon active" /> : <XCircle size={16} className="flag-icon inactive" />}
              </div>
              <div className={`flag-item ${incident.flag_data_exfiltration ? 'flag-active' : ''}`}>
                <span className="flag-label">Data Exfiltration</span>
                {incident.flag_data_exfiltration ? <CheckCircle size={16} className="flag-icon active" /> : <XCircle size={16} className="flag-icon inactive" />}
              </div>
              <div className={`flag-item ${incident.flag_port_scan ? 'flag-active' : ''}`}>
                <span className="flag-label">Port Scan</span>
                {incident.flag_port_scan ? <CheckCircle size={16} className="flag-icon active" /> : <XCircle size={16} className="flag-icon inactive" />}
              </div>
              <div className={`flag-item ${incident.flag_after_hours ? 'flag-active' : ''}`}>
                <span className="flag-label">After Hours</span>
                {incident.flag_after_hours ? <CheckCircle size={16} className="flag-icon active" /> : <XCircle size={16} className="flag-icon inactive" />}
              </div>
            </div>
          </div>

          {ipInfo && (
            <div className="modal-section">
              <h3>Threat Intelligence for {incident.source_ip}</h3>
              <div className="detail-grid">
                <div className="detail-item">
                  <label>Country</label>
                  <span className="detail-value">{ipInfo.country || ipInfo.location?.country || 'N/A'}</span>
                </div>
                <div className="detail-item">
                  <label>ISP</label>
                  <span className="detail-value">{ipInfo.isp || 'N/A'}</span>
                </div>
                <div className="detail-item">
                  <label>Risk Score</label>
                  <span className={`risk-badge risk-${(ipInfo.risk_score ?? 0) >= 75 ? 'high' : (ipInfo.risk_score ?? 0) >= 50 ? 'medium' : 'low'}`}>
                    {ipInfo.risk_score ?? 'N/A'}
                  </span>
                </div>
                <div className="detail-item">
                  <label>Abuse Velocity</label>
                  <span className="detail-value">{ipInfo.abuse_velocity || 'N/A'}</span>
                </div>
                <div className="detail-item">
                  <label>Total Reports</label>
                  <span className="detail-value">{ipInfo.total_reports ?? 0}</span>
                </div>
                <div className="detail-item">
                  <label>Distinct Users</label>
                  <span className="detail-value">{ipInfo.num_distinct_users ?? 0}</span>
                </div>
              </div>
              {Array.isArray(ipInfo.threat_type) && ipInfo.threat_type.length > 0 && (
                <div className="threat-type-tags">
                  {ipInfo.threat_type.map((type, i) => (
                    <span key={i} className="threat-type-tag">{type}</span>
                  ))}
                </div>
              )}
              <div className="threat-indicators">
                {ipInfo.is_tor_node && <span className="threat-indicator tor">TOR Node</span>}
                {ipInfo.is_vpn && <span className="threat-indicator vpn">VPN</span>}
                {ipInfo.is_proxy && <span className="threat-indicator proxy">Proxy</span>}
                {ipInfo.is_datacenter && <span className="threat-indicator dc">Datacenter</span>}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

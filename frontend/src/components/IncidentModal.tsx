import { useState, useRef, useEffect } from 'react';
import { X, CheckCircle, XCircle, Send, Loader2, MessageSquare, FileText, ChevronDown } from 'lucide-react';
import type { Incident } from '../services/api';
import { sendChatMessage } from '../services/api';

const ALL_ANALYSTS = ['Sahil', 'Aabaan', 'Tyler', 'Johnny Silverhand', 'Basma'];

// Custom dropdown — fully styled, no native OS chrome
interface DropdownOption { value: string; label: string; color?: string; }
function CustomDropdown({ value, options, onChange, className }: {
  value: string;
  options: DropdownOption[];
  onChange: (v: string) => void;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const selected = options.find(o => o.value === value) ?? options[0];

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  return (
    <div ref={ref} className={`imd-dropdown ${className ?? ''}`} onClick={(e) => e.stopPropagation()}>
      <button
        className="imd-dropdown-trigger"
        onClick={() => setOpen(o => !o)}
        type="button"
      >
        <span style={{ color: selected.color ?? 'var(--text-primary)', fontWeight: 600 }}>
          {selected.label}
        </span>
        <ChevronDown size={12} className={`imd-chevron ${open ? 'imd-chevron-open' : ''}`} />
      </button>
      {open && (
        <div className="imd-dropdown-list">
          {options.map(opt => (
            <button
              key={opt.value}
              className={`imd-dropdown-item ${opt.value === value ? 'imd-dropdown-item-active' : ''}`}
              onClick={() => { onChange(opt.value); setOpen(false); }}
              type="button"
            >
              <span style={{ color: opt.value === value ? (opt.color ?? 'var(--accent)') : (opt.color ?? 'var(--text-primary)') }}>
                {opt.label}
              </span>
              {opt.value === value && <span className="imd-check">✓</span>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

interface IncidentModalProps {
  incident: Incident;
  onClose: () => void;
  onIPClick?: (ip: string) => void;
  onStatusChange?: (id: string, status: string) => void;
  onAssigneeChange?: (id: string, assignee: string) => void;
  onManageIncident?: (incident: Incident, status: 'resolved') => void;
}

interface ChatMsg {
  role: 'user' | 'ai';
  content: string;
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

export function IncidentModal({ incident, onClose, onIPClick, onStatusChange, onAssigneeChange, onManageIncident }: IncidentModalProps) {
  const severity = incident.severity || deriveSeverity(incident.anomaly_score ?? 0);
  const [tab, setTab] = useState<'details' | 'chat'>('details');
  const [currentStatus, setCurrentStatus] = useState(incident.status || 'new');
  const [currentAssignee, setCurrentAssignee] = useState(incident.assigned_to || '');
  const [validationError, setValidationError] = useState<string | null>(null);

  const incidentId = String(incident._id || incident.incident_id || '');

  const handleStatusChange = (newStatus: string) => {
    setValidationError(null);
    // Block direct status changes on already-resolved/closed incidents.
    // The only way to re-open is by unassigning the analyst.
    if (incident.status === 'resolved' || incident.status === 'closed') {
      setValidationError('Cannot change status of a resolved incident here. Unassign the analyst to re-open it.');
      return;
    }
    // Active requires an assignee
    if (newStatus === 'active' && !currentAssignee) {
      setValidationError('Assign the incident to an analyst before setting it to Active.');
      return;
    }
    // Resolved opens the manage sidebar
    if (newStatus === 'resolved') {
      if (!currentAssignee) {
        setValidationError('Assign the incident to an analyst before resolving.');
        return;
      }
      onManageIncident?.(incident, 'resolved');
      return;
    }
    // Don't optimistically update — let parent update selectedIncident → useEffect will sync
    onStatusChange?.(incidentId, newStatus);
  };

  const handleAssigneeChange = (newAssignee: string) => {
    setValidationError(null);
    setCurrentAssignee(newAssignee);
    // Mirror status logic from DashboardPage so the dropdown is in sync immediately
    if (newAssignee && (currentStatus === 'new' || !currentStatus)) {
      setCurrentStatus('active' as Incident['status']);
    } else if (!newAssignee && (currentStatus === 'active' || currentStatus === 'resolved')) {
      setCurrentStatus('new' as Incident['status']);
    }
    onAssigneeChange?.(incidentId, newAssignee);
  };

  // Keep local state in sync when incident prop changes
  useEffect(() => { setCurrentStatus(incident.status || 'new'); }, [incident.status]);
  useEffect(() => { setCurrentAssignee(incident.assigned_to || ''); }, [incident.assigned_to]);

  // Chat state
  const [chatMessages, setChatMessages] = useState<ChatMsg[]>([
    {
      role: 'ai',
      content: `I have full context about Incident #${incident.incident_id || 'N/A'}. This is a ${severity.toUpperCase()} severity incident (Attack: ${incident.label || 'Unknown'}) from source IP ${incident.source_ip}. Ask me anything — what happened, the risk level, recommended actions, or anything about this incident.`,
    },
  ]);
  const [chatInput, setChatInput] = useState('');
  const [isChatLoading, setIsChatLoading] = useState(false);
  const chatEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [chatMessages]);

  const incidentContext = {
    incident_id: incident.incident_id,
    severity: incident.severity,
    label: incident.label,
    status: incident.status,
    source_ip: incident.source_ip,
    dest_ip: incident.dest_ip,
    user: incident.user,
    privilege: incident.privilege,
    role: incident.role,
    anomaly_score: incident.anomaly_score,
    priority_score: incident.priority_score,
    failed_login_count_1min: incident.failed_login_count_1min,
    bytes_out_sum_10min: incident.bytes_out_sum_10min,
    connection_count_1min: incident.connection_count_1min,
    travel_speed_mph: incident.travel_speed_mph,
    hour_of_day: incident.hour_of_day,
    threat_flags: incident.threat_flags,
    ip_country: incident.ip_country,
    ip_city: incident.ip_city,
    ip_isp: incident.ip_isp,
    flag_brute_force: incident.flag_brute_force,
    flag_impossible_travel: incident.flag_impossible_travel,
    flag_data_exfiltration: incident.flag_data_exfiltration,
    flag_port_scan: incident.flag_port_scan,
    flag_after_hours: incident.flag_after_hours,
    // Resolution context — helps AI understand what analysts concluded
    incident_name: incident.incident_name,
    comment: incident.comment,
    classification: incident.classification,
    resolution: incident.resolution,
    resolved_by: incident.resolved_by,
  };

  const handleSendChat = async () => {
    const msg = chatInput.trim();
    if (!msg || isChatLoading) return;
    setChatInput('');
    setChatMessages((prev) => [...prev, { role: 'user', content: msg }]);
    setIsChatLoading(true);
    try {
      const result = await sendChatMessage(msg, incidentContext);
      setChatMessages((prev) => [
        ...prev,
        { role: 'ai', content: result.message || result.error || 'No response' },
      ]);
    } catch {
      setChatMessages((prev) => [
        ...prev,
        { role: 'ai', content: 'Failed to connect to AI assistant. Please try again.' },
      ]);
    } finally {
      setIsChatLoading(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendChat();
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="incident-modal incident-modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-header-left">
            <h2>Incident Details</h2>
            <span className="modal-incident-id">#{incident.incident_id || 'N/A'}</span>
          </div>
          <div className="modal-actions">
            <button className="modal-close" onClick={onClose}>
              <X size={20} />
            </button>
          </div>
        </div>

        <div className="modal-tab-bar">
          <button
            className={`modal-tab ${tab === 'details' ? 'modal-tab-active' : ''}`}
            onClick={() => setTab('details')}
          >
            <FileText size={14} />
            Details
          </button>
          <button
            className={`modal-tab ${tab === 'chat' ? 'modal-tab-active' : ''}`}
            onClick={() => setTab('chat')}
          >
            <MessageSquare size={14} />
            AI Assistant
          </button>
        </div>

        {validationError && (
          <div className="modal-validation-error" onClick={() => setValidationError(null)}>
            ⚠ {validationError}
          </div>
        )}

        <div className="modal-body">
          {tab === 'details' && (
            <>
              <div className="modal-section">
                <h3>Incident Information</h3>
                <div className="detail-grid">
                  <div className="detail-item">
                    <label>Incident ID</label>
                    <span className="detail-value mono">{incident.incident_id || 'N/A'}</span>
                  </div>
                  <div className="detail-item">
                    <label>Date &amp; Time</label>
                    <span className="detail-value">
                      {incident.timestamp
                        ? new Date(incident.timestamp).toLocaleString('en-US', {
                            month: '2-digit', day: '2-digit', year: '2-digit',
                            hour: '2-digit', minute: '2-digit', hour12: true,
                          })
                        : 'N/A'}
                    </span>
                  </div>
                  <div className="detail-item">
                    <label>Severity</label>
                    <span className={`severity-badge severity-${severity}`}>{severity}</span>
                  </div>
                  <div className="detail-item">
                    <label>Status</label>
                    <CustomDropdown
                      value={currentStatus}
                      onChange={handleStatusChange}
                      options={[
                        { value: 'new',      label: 'New',      color: 'var(--accent)' },
                        { value: 'active',   label: 'Active',   color: '#ff8c42' },
                        { value: 'resolved', label: 'Resolved', color: '#06d6a0' },
                        { value: 'closed',   label: 'Closed',   color: 'var(--text-muted)' },
                      ]}
                    />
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
                    {(incident.status === 'closed' || incident.assigned_to === 'AI_SIEM_PROXY') ? (
                      <span className="ai-proxy-badge">
                        AI_SIEM_PROXY
                      </span>
                    ) : (
                    <CustomDropdown
                      value={currentAssignee}
                      onChange={handleAssigneeChange}
                      options={[
                        { value: '', label: 'Unassigned', color: 'var(--text-muted)' },
                        ...ALL_ANALYSTS.map(a => ({ value: a, label: a }))
                      ]}
                    />
                    )}
                  </div>
                  <div className="detail-item">
                    <label>Attack Type</label>
                    <span className="attack-badge">{incident.label || 'Unknown'}</span>
                  </div>
                  <div className="detail-item">
                    <label>Source IP</label>
                    {onIPClick ? (
                      <button className="modal-ip-link" onClick={() => onIPClick(incident.source_ip)} title="View IP intelligence">
                        {incident.source_ip || 'N/A'}
                      </button>
                    ) : (
                      <span className="detail-value mono">{incident.source_ip || 'N/A'}</span>
                    )}
                  </div>
                  <div className="detail-item">
                    <label>Dest IP</label>
                    {onIPClick && incident.dest_ip ? (
                      <button className="modal-ip-link" onClick={() => onIPClick(incident.dest_ip)} title="View IP intelligence">
                        {incident.dest_ip}
                      </button>
                    ) : (
                      <span className="detail-value mono">{incident.dest_ip || 'N/A'}</span>
                    )}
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

              {/* Resolution Notes — shown whenever resolution data exists.
                  Title is "Resolution Notes" when resolved/closed, otherwise "Old Resolution Notes" */}
              {(incident.comment || incident.classification || incident.resolution || incident.resolved_by) && (
                <div className={`modal-section resolution-notes-section${
                  incident.status !== 'resolved' && incident.status !== 'closed' ? ' resolution-notes-old' : ''
                }`}>
                  <h3>{incident.status === 'resolved' || incident.status === 'closed'
                    ? 'Resolution Notes'
                    : 'Old Resolution Notes'}</h3>
                  <div className="detail-grid">
                    {incident.incident_name && (
                      <div className="detail-item detail-item-full">
                        <label>Incident Name</label>
                        <span className="detail-value">{incident.incident_name}</span>
                      </div>
                    )}
                    {incident.classification && (
                      <div className="detail-item">
                        <label>Classification</label>
                        <span className="resolution-classification-badge">{incident.classification}</span>
                      </div>
                    )}
                    {incident.resolved_by && (
                      <div className="detail-item">
                        <label>Resolved By</label>
                        <span className="detail-value">{incident.resolved_by}</span>
                      </div>
                    )}
                    {incident.resolution && (
                      <div className="detail-item detail-item-full">
                        <label>Resolution</label>
                        <span className="detail-value">{incident.resolution}</span>
                      </div>
                    )}
                    {incident.comment && (
                      <div className="detail-item detail-item-full">
                        <label>Analyst Comment</label>
                        <div className="resolution-comment-box">{incident.comment}</div>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </>
          )}

          {tab === 'chat' && (
            <div className="incident-chat-container">
              <div className="incident-chat-messages">
                {chatMessages.map((msg, i) => (
                  <div key={i} className={`incident-chat-msg incident-chat-msg-${msg.role}`}>
                    <div className="incident-chat-bubble">
                      {msg.content.split('\n').map((line, j) => (
                        <span key={j}>{line}{j < msg.content.split('\n').length - 1 && <br />}</span>
                      ))}
                    </div>
                  </div>
                ))}
                {isChatLoading && (
                  <div className="incident-chat-msg incident-chat-msg-ai">
                    <div className="incident-chat-bubble incident-chat-typing">
                      <Loader2 size={14} className="loading-spinner" />
                      <span>Analyzing incident...</span>
                    </div>
                  </div>
                )}
                <div ref={chatEndRef} />
              </div>
              <div className="incident-chat-input-row">
                <textarea
                  className="incident-chat-input"
                  placeholder="Ask about this incident... (Enter to send, Shift+Enter for new line)"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  onKeyDown={handleKeyDown}
                  rows={2}
                  disabled={isChatLoading}
                />
                <button
                  className="incident-chat-send"
                  onClick={handleSendChat}
                  disabled={!chatInput.trim() || isChatLoading}
                  title="Send message"
                >
                  <Send size={16} />
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

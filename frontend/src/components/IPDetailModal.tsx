import { useState, useEffect } from 'react';
import { X, ShieldOff, Loader2, ShieldCheck } from 'lucide-react';
import type { IPInfo } from '../services/api';
import { blockIP, unblockIP } from '../services/api';
import { getCurrentUser } from '../services/auth';

interface IPDetailModalProps {
  ip: string;
  info: IPInfo | null;
  loading: boolean;
  onClose: () => void;
  onBlocked?: () => void;
  onUnblocked?: () => void;
}

export function IPDetailModal({ ip, info, loading, onClose, onBlocked, onUnblocked }: IPDetailModalProps) {
  const [isBlocking, setIsBlocking] = useState(false);
  const [isUnblocking, setIsUnblocking] = useState(false);
  const [isBlocked, setIsBlocked] = useState(info?.status === 'Blocked');
  const [blockError, setBlockError] = useState<string | null>(null);

  // Sync blocked state when info loads asynchronously (info starts null, then resolves)
  useEffect(() => {
    if (info !== null && info !== undefined) {
      setIsBlocked(info.status === 'Blocked');
    }
  }, [info?.status]);

  const handleBlock = async () => {
    const confirmed = window.confirm(
      `Block IP address ${ip}?\n\nThis will mark the IP as blocked in the threat intelligence database. You can unblock it at any time.`
    );
    if (!confirmed) return;
    setIsBlocking(true);
    setBlockError(null);
    try {
      const result = await blockIP(ip, getCurrentUser(), `Blocked by ${getCurrentUser()}`);
      if (result.success) {
        setIsBlocked(true);
        onBlocked?.();
      } else {
        setBlockError(result.error || result.message || 'Failed to block IP');
      }
    } catch {
      setBlockError('Failed to block IP — check authentication');
    } finally {
      setIsBlocking(false);
    }
  };

  const handleUnblock = async () => {
    const confirmed = window.confirm(
      `Unblock IP address ${ip}?\n\nWarning: This will restore the IP to Active status. Only unblock if you have confirmed this IP is no longer a threat.`
    );
    if (!confirmed) return;
    setIsUnblocking(true);
    setBlockError(null);
    try {
      const result = await unblockIP(ip);
      if (result.success) {
        setIsBlocked(false);
        onUnblocked?.();
      } else {
        setBlockError(result.error || result.message || 'Failed to unblock IP');
      }
    } catch {
      setBlockError('Failed to unblock IP — check authentication');
    } finally {
      setIsUnblocking(false);
    }
  };

  const threatTypes = Array.isArray(info?.threat_type)
    ? info!.threat_type
    : info?.threat_type
    ? [info.threat_type]
    : [];

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="incident-modal ip-detail-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2>IP Intelligence</h2>
            <div className="ip-detail-address">{ip}</div>
          </div>
          <div className="modal-actions">
            {isBlocked ? (
              <div className="blocked-ip-actions">
                <span className="ip-blocked-badge">
                  <ShieldCheck size={13} /> Blocked
                </span>
                <button
                  className="ip-unblock-btn"
                  onClick={handleUnblock}
                  disabled={isUnblocking}
                  title="Remove block on this IP"
                >
                  <ShieldOff size={13} />
                  {isUnblocking ? 'Unblocking…' : 'Unblock IP'}
                </button>
              </div>
            ) : (
              <button
                className="block-ip-btn"
                onClick={handleBlock}
                disabled={isBlocking || loading}
              >
                <ShieldOff size={13} />
                {isBlocking ? 'Blocking…' : 'Block IP'}
              </button>
            )}
            <button className="modal-close" onClick={onClose}>
              <X size={20} />
            </button>
          </div>
        </div>

        <div className="modal-body">
          {loading && (
            <div className="ip-loading">
              <Loader2 className="loading-spinner" size={32} />
              <span>Loading reputation data…</span>
            </div>
          )}

          {!loading && !info && (
            <div className="ip-no-data">
              No reputation data found for <strong>{ip}</strong>.<br />
              <span style={{ fontSize: '11px', opacity: 0.6 }}>This IP may be internal or not in the threat database.</span>
            </div>
          )}

          {!loading && info && (
            <>
              {/* Risk hero row */}
              <div className="ip-risk-hero">
                <span
                  className={`risk-badge risk-${
                    (info.risk_score ?? 0) >= 75 ? 'high' : (info.risk_score ?? 0) >= 50 ? 'medium' : 'low'
                  }`}
                  style={{ fontSize: '14px', padding: '6px 14px' }}
                >
                  Risk Score: {info.risk_score ?? 'N/A'}
                </span>
                {info.category && (
                  <span className="ip-category-tag">{info.category}</span>
                )}
                {isBlocked && (
                  <span className="blocked-badge" style={{ fontSize: '11px' }}>Blocked</span>
                )}
              </div>

              {/* Description */}
              {info.description && (
                <div className="ip-description">{info.description}</div>
              )}

              <div className="modal-section">
                <h3>Location &amp; Network</h3>
                <div className="detail-grid">
                  <div className="detail-item">
                    <label>City</label>
                    <span className="detail-value">{info.city || info.location?.city || 'N/A'}</span>
                  </div>
                  <div className="detail-item">
                    <label>Country</label>
                    <span className="detail-value">{info.country || info.location?.country || 'N/A'}</span>
                  </div>
                  <div className="detail-item">
                    <label>ISP</label>
                    <span className="detail-value">{info.isp || 'N/A'}</span>
                  </div>
                  <div className="detail-item">
                    <label>Last Seen</label>
                    <span className="detail-value">
                      {info.last_seen
                        ? new Date(info.last_seen).toLocaleString('en-US', { month: '2-digit', day: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', hour12: true })
                        : info.last_reported || 'N/A'}
                    </span>
                  </div>
                </div>
              </div>

              <div className="modal-section">
                <h3>Threat Profile</h3>
                <div className="detail-grid">
                  <div className="detail-item">
                    <label>Threat Type</label>
                    <span className="detail-value">{Array.isArray(info.threat_type) ? info.threat_type.join(', ') : (info.threat_type || 'N/A')}</span>
                  </div>
                  <div className="detail-item">
                    <label>Category</label>
                    <span className="detail-value">{info.category || 'N/A'}</span>
                  </div>
                  <div className="detail-item">
                    <label>Total Reports</label>
                    <span className="detail-value">{info.total_reports ?? 0}</span>
                  </div>
                  <div className="detail-item">
                    <label>Distinct Users</label>
                    <span className="detail-value">{info.num_distinct_users ?? 0}</span>
                  </div>
                  {info.abuse_velocity && (
                    <div className="detail-item">
                      <label>Abuse Velocity</label>
                      <span className="detail-value">{info.abuse_velocity}</span>
                    </div>
                  )}
                </div>
                {threatTypes.length > 0 && (
                  <div className="threat-type-tags" style={{ marginTop: '12px' }}>
                    {threatTypes.map((t, i) => <span key={i} className="threat-type-tag">{t}</span>)}
                  </div>
                )}
              </div>

              {/* MITRE ATT&CK section */}
              {info.mitre_attack && (
                <div className="modal-section">
                  <h3>MITRE ATT&amp;CK</h3>
                  <div className="mitre-card">
                    <div className="mitre-row">
                      <span className="mitre-id">{info.mitre_attack.technique_id}</span>
                      <span className="mitre-name">{info.mitre_attack.technique_name}</span>
                    </div>
                    {info.mitre_attack.tactic && (
                      <div className="mitre-tactic">Tactic: {info.mitre_attack.tactic}</div>
                    )}
                    {info.mitre_attack.reference_url && (
                      <a className="mitre-link" href={info.mitre_attack.reference_url} target="_blank" rel="noopener noreferrer">
                        View on MITRE ATT&amp;CK →
                      </a>
                    )}
                  </div>
                </div>
              )}

              <div className="modal-section">
                <h3>Network Flags</h3>
                <div className="ip-flags-row">
                  <span className={`ip-flag-chip ${info.is_tor_node ? 'flag-chip-active' : 'flag-chip-inactive'}`}>
                    TOR Node
                  </span>
                  <span className={`ip-flag-chip ${info.is_vpn ? 'flag-chip-active' : 'flag-chip-inactive'}`}>
                    VPN
                  </span>
                  <span className={`ip-flag-chip ${info.is_proxy ? 'flag-chip-active' : 'flag-chip-inactive'}`}>
                    Proxy
                  </span>
                  <span className={`ip-flag-chip ${info.is_datacenter ? 'flag-chip-active' : 'flag-chip-inactive'}`}>
                    Datacenter
                  </span>
                </div>
              </div>
            </>
          )}

          {blockError && (
            <div className="ip-block-error">{blockError}</div>
          )}
        </div>
      </div>
    </div>
  );
}

import { Globe } from 'lucide-react';
import type { IPInfo } from '../services/api';

interface ThreatIntelPanelProps {
  threatIntel: IPInfo[];
  threatPage: number;
  threatTotalPages: number;
  setThreatPage: (page: number) => void;
}

export function ThreatIntelPanel({ threatIntel, threatPage, threatTotalPages, setThreatPage }: ThreatIntelPanelProps) {
  return (
    <section className="threat-intel-section">
      <h3 className="section-title">
        <Globe size={18} />
        Threat Intelligence
      </h3>
      <div className="threat-intel-grid">
        {threatIntel.map((intel) => (
          <div key={intel.ip} className="threat-card">
            <div className="threat-header">
              <span className="threat-ip">{intel.ip}</span>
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
        ))}
      </div>
      <div className="threat-pagination">
        <button
          className="pagination-btn"
          onClick={() => setThreatPage(Math.max(1, threatPage - 1))}
          disabled={threatPage === 1}
        >
          Prev
        </button>
        <span className="pagination-page">
          {threatPage} / {threatTotalPages}
        </span>
        <button
          className="pagination-btn"
          onClick={() => setThreatPage(Math.min(threatTotalPages, threatPage + 1))}
          disabled={threatPage === threatTotalPages}
        >
          Next
        </button>
      </div>
    </section>
  );
}

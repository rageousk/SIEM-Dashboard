import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell
} from 'recharts';
import { AlertTriangle, TrendingUp, Activity, ShieldAlert, ShieldX } from 'lucide-react';
import { useState, useEffect } from 'react';

interface StatsChartsProps {
  stats: {
    total: number;
    critical: number;
    avgRisk: number;
    mttrDisplay: string;
    mttrGood: boolean;
    unresolved: number;
    newBacklog: number;
    activeCount: number;
    closedCount: number;
    critHighUnresolved: number;
    critUnresolved: number;
  };
  severityData: { name: string; value: number }[];
  attackTypeData: { name: string; value: number }[];
  analystData: { name: string; count: number; isAI: boolean }[];
  topIPsData: { ip: string; count: number }[];
  blockedIPsCount: number;
  onBlockedIPsClick: () => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ff4d6d',
  high: '#ff8c42',
  medium: '#ffd166',
  low: '#06d6a0',
  informational: '#748ffc',
};

const LABEL_COLORS: Record<string, string> = {
  'Brute Force': '#ff6b6b',
  'Impossible Travel': '#ffa94d',
  'Data Exfiltration': '#ffd43b',
  'Port Scan': '#69db7c',
  'After Hours': '#74c0fc',
  'Beaconing': '#da77f2',
  'Normal': '#00ffea',
};

const ANALYST_COLORS = ['#00d4ff', '#748ffc', '#ffd166', '#06d6a0', '#ff8c42', '#ff4d6d'];

export function StatsCharts({ stats, severityData, attackTypeData, analystData, topIPsData, totalIncidents, blockedIPsCount, onBlockedIPsClick }: StatsChartsProps) {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    return (document.documentElement.getAttribute('data-theme') as 'light' | 'dark') || 'dark';
  });

  useEffect(() => {
    const observer = new MutationObserver(() => {
      const newTheme = document.documentElement.getAttribute('data-theme') as 'light' | 'dark' || 'dark';
      setTheme(newTheme);
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => observer.disconnect();
  }, []);

  const chartTextColor = theme === 'light' ? '#1e293b' : '#f0f4f8';
  const chartMutedColor = theme === 'light' ? '#374151' : '#a8b8cc';
  const tooltipBg = theme === 'light' ? 'rgba(255, 255, 255, 0.95)' : 'rgba(8, 15, 30, 0.95)';
  const tooltipBorder = theme === 'light' ? 'rgba(2, 132, 199, 0.2)' : 'rgba(0, 212, 255, 0.2)';

  const total = severityData.reduce((sum, item) => sum + item.value, 0) || totalIncidents;
  return (
    <>
      <section className="stats-section">

        {/* Card 1: Incident Overview (merged) */}
        <div className="stat-card stat-card-total stat-card-wide">
          <div className="stat-icon stat-icon-blue">
            <AlertTriangle size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-label">Total Incidents</span>
            <span className="stat-value">{stats.total.toLocaleString()}</span>
            <div className="stat-overview-row">
              <div className="stat-overview-chip stat-overview-new">
                <span className="stat-overview-num">{stats.newBacklog.toLocaleString()}</span>
                <span className="stat-overview-lbl">New</span>
              </div>
              <div className="stat-overview-chip stat-overview-active">
                <span className="stat-overview-num">{stats.activeCount.toLocaleString()}</span>
                <span className="stat-overview-lbl">Active</span>
              </div>
              <div className="stat-overview-chip stat-overview-closed">
                <span className="stat-overview-num">{stats.closedCount.toLocaleString()}</span>
                <span className="stat-overview-lbl">Closed</span>
              </div>
            </div>
          </div>
        </div>

        {/* Card 2: Critical & High Unresolved */}
        <div className="stat-card stat-card-danger">
          <div className="stat-icon stat-icon-red">
            <ShieldAlert size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-label">Critical + High Open</span>
            <span className="stat-value">{stats.critHighUnresolved.toLocaleString()}</span>
            <span className="stat-sub">
              <span style={{ color: '#ff4d6d', fontWeight: 600, fontSize: 11 }}>{stats.critUnresolved} critical</span>
              <span className="stat-sub-dot">·</span>
              <span style={{ color: '#ff8c42', fontWeight: 600, fontSize: 11 }}>{stats.critHighUnresolved - stats.critUnresolved} high</span>
            </span>
          </div>
        </div>

        {/* Card 3: MTTR */}
        <div className="stat-card stat-card-risk">
          <div className="stat-icon stat-icon-yellow">
            <Activity size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-label">Avg Time to Resolve</span>
            <div className="stat-value-row">
              <span className="stat-value" style={{ fontSize: 28 }}>{stats.mttrDisplay}</span>
              <span className={`stat-badge ${stats.mttrDisplay === '—' ? 'stat-badge-med' : stats.mttrGood ? 'stat-badge-low' : 'stat-badge-danger'}`}>
                {stats.mttrDisplay === '—' ? 'no data' : stats.mttrGood ? 'Good' : 'Slow'}
              </span>
            </div>
            <span className="stat-sub">
              <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>mean time to resolve (MTTR)</span>
            </span>
          </div>
        </div>

        {/* Card 4: Blocked IPs */}
        <div className="stat-card stat-card-bf stat-card-clickable" onClick={onBlockedIPsClick} title="View blocked IPs">
          <div className="stat-icon stat-icon-orange">
            <ShieldX size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-label">Blocked IPs</span>
            <span className="stat-value">{blockedIPsCount.toLocaleString()}</span>
            <span className="stat-sub">
              <span className="stat-sub-open">malicious addresses</span>
              <span className="stat-sub-dot">&middot;</span>
              <span style={{ color: 'var(--text-secondary)' }}>click to view list</span>
            </span>
          </div>
        </div>

      </section>

      <section className="charts-section">
        <div className="chart-card chart-severity">
          <h3 className="chart-title">Severity Distribution</h3>
          <div style={{ display: 'flex', alignItems: 'center', height: 220 }}>
            <div style={{ width: 150, paddingRight: 8, flexShrink: 0 }}>
              {severityData.map((item) => (
                <div key={item.name} style={{ 
                  display: 'flex',
                  flexDirection: 'column',
                  marginBottom: 9,
                }}>
                  <span style={{ color: SEVERITY_COLORS[item.name] ?? '#94a3b8', fontWeight: 700, fontSize: 12, textTransform: 'capitalize', letterSpacing: '0.02em' }}>
                    {item.name}
                  </span>
                  <span style={{ color: chartTextColor, fontSize: 13, fontWeight: 500 }}>
                    {item.value.toLocaleString()} ({Math.round(item.value / total * 100)}%)
                  </span>
                </div>
              ))}
            </div>
            <div style={{ flex: 1 }}>
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={severityData}
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={80}
                    paddingAngle={2}
                    dataKey="value"
                  >
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] ?? '#94a3b8'} />
                    ))}
                  </Pie>
                  <text x="50%" y="46%" textAnchor="middle" dominantBaseline="middle"
                    style={{ fontSize: 18, fontWeight: 700, fill: chartTextColor }}>
                    {total.toLocaleString()}
                  </text>
                  <text x="50%" y="58%" textAnchor="middle" dominantBaseline="middle"
                    style={{ fontSize: 11, fill: chartMutedColor, textTransform: 'uppercase', letterSpacing: 2, fontWeight: 600 }}>
                    total
                  </text>
                  <Tooltip
                    contentStyle={{
                      background: tooltipBg,
                      border: `1px solid ${tooltipBorder}`,
                      borderRadius: '8px',
                      color: chartTextColor,
                    }}
                    formatter={(value, _name, props) => [
                      `${value} (${Math.round((value as number) / total * 100)}%)`,
                      props.payload?.name
                    ]}
                    itemStyle={{ color: chartTextColor }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        <div className="chart-card chart-attacks">
          <h3 className="chart-title">Attack Types</h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={attackTypeData} layout="vertical" margin={{ top: 4, right: 16, bottom: 4, left: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" horizontal={false} />
              <XAxis type="number" stroke={chartMutedColor} fontSize={12} tickLine={false} axisLine={false} />
              <YAxis type="category" dataKey="name" stroke={chartMutedColor} fontSize={12} width={115} tickLine={false} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
                cursor={{ fill: 'rgba(255,255,255,0.04)' }}
              />
              <Bar dataKey="value" radius={[0, 4, 4, 0]} maxBarSize={18}>
                {attackTypeData.map((entry) => (
                  <Cell key={entry.name} fill={LABEL_COLORS[entry.name] || '#00d4ff'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card chart-risk">
          <h3 className="chart-title">Resolved by Analyst</h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={analystData} layout="vertical" margin={{ top: 4, right: 24, bottom: 4, left: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" horizontal={false} />
              <XAxis type="number" stroke={chartMutedColor} fontSize={12} tickLine={false} axisLine={false} allowDecimals={false} />
              <YAxis type="category" dataKey="name" stroke={chartMutedColor} fontSize={11} width={118} tickLine={false} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
                cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                formatter={(value) => [`${value} resolved`, 'Count']}
              />
              <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={18}>
                {analystData.map((entry, index) => (
                  <Cell key={entry.name} fill={entry.isAI ? '#00ffea' : ANALYST_COLORS[(index) % ANALYST_COLORS.length]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card chart-timeline">
          <h3 className="chart-title">Top 10 Source IPs</h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={topIPsData} layout="vertical" margin={{ top: 4, right: 24, bottom: 4, left: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" horizontal={false} />
              <XAxis type="number" stroke={chartMutedColor} fontSize={12} tickLine={false} axisLine={false} allowDecimals={false} />
              <YAxis type="category" dataKey="ip" stroke={chartMutedColor} fontSize={11} width={108} tickLine={false} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
                cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                formatter={(value) => [`${value} incidents`, 'Count']}
              />
              <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={16}>
                {topIPsData.map((_entry, index) => (
                  <Cell key={index} fill={index === 0 ? '#ff4d6d' : index === 1 ? '#ff8c42' : index === 2 ? '#ffd166' : '#00d4ff'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>
    </>
  );
}

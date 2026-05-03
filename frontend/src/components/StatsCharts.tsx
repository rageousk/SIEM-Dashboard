import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell
} from 'recharts';
import { AlertTriangle, TrendingUp, Shield, Zap, XCircle } from 'lucide-react';
import { useState, useEffect } from 'react';

interface StatsChartsProps {
  stats: {
    total: number;
    critical: number;
    avgRisk: number;
    bruteForce: number;
    avgPriority: number;
  };
  severityData: { name: string; value: number }[];
  attackTypeData: { name: string; value: number }[];
  analystData: { name: string; count: number }[];
  topIPsData: { ip: string; count: number }[];
  totalIncidents: number;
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

export function StatsCharts({ stats, severityData, attackTypeData, analystData, topIPsData, totalIncidents }: StatsChartsProps) {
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

  const chartTextColor = theme === 'light' ? '#1e293b' : '#e2e8f0';
  const chartMutedColor = theme === 'light' ? '#64748b' : '#7f8ea3';
  const tooltipBg = theme === 'light' ? 'rgba(255, 255, 255, 0.95)' : 'rgba(8, 15, 30, 0.95)';
  const tooltipBorder = theme === 'light' ? 'rgba(2, 132, 199, 0.2)' : 'rgba(0, 212, 255, 0.2)';

  const total = severityData.reduce((sum, item) => sum + item.value, 0) || totalIncidents;
  return (
    <>
      <section className="stats-section">
        <div className="stat-card">
          <div className="stat-icon stat-icon-blue">
            <AlertTriangle size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-value">{stats.total}</span>
            <span className="stat-label">Total Incidents</span>
          </div>
        </div>
        <div className="stat-card stat-card-danger">
          <div className="stat-icon stat-icon-red">
            <XCircle size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-value">{stats.critical}</span>
            <span className="stat-label">Critical Alerts</span>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-icon stat-icon-yellow">
            <TrendingUp size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-value">{stats.avgRisk}</span>
            <span className="stat-label">Avg Risk Score</span>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-icon stat-icon-purple">
            <Shield size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-value">{stats.avgPriority}</span>
            <span className="stat-label">Avg Priority</span>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-icon stat-icon-orange">
            <Zap size={20} />
          </div>
          <div className="stat-content">
            <span className="stat-value">{stats.bruteForce}</span>
            <span className="stat-label">Brute Force</span>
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
                  <span style={{ color: SEVERITY_COLORS[item.name] ?? '#94a3b8', fontWeight: 600, fontSize: 12, textTransform: 'capitalize' }}>
                    {item.name}
                  </span>
                  <span style={{ color: chartTextColor, fontSize: 12 }}>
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
                    style={{ fontSize: 10, fill: chartMutedColor, textTransform: 'uppercase', letterSpacing: 1 }}>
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
              <XAxis type="number" stroke={chartMutedColor} fontSize={11} tickLine={false} axisLine={false} />
              <YAxis type="category" dataKey="name" stroke={chartMutedColor} fontSize={11} width={115} tickLine={false} />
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
              <XAxis type="number" stroke={chartMutedColor} fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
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
                  <Cell key={entry.name} fill={ANALYST_COLORS[index % ANALYST_COLORS.length]} />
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
              <XAxis type="number" stroke={chartMutedColor} fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
              <YAxis type="category" dataKey="ip" stroke={chartMutedColor} fontSize={10} width={108} tickLine={false} />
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

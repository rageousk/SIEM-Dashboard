import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, LineChart, Line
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
  riskDistributionData: { name: string; count: number }[];
  hourlyData: { hour: number; count: number }[];
  totalIncidents: number;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ff4d6d',
  high: '#ff8c42',
  medium: '#ffd166',
  low: '#06d6a0',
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

export function StatsCharts({ stats, severityData, attackTypeData, riskDistributionData, hourlyData, totalIncidents }: StatsChartsProps) {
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

  const total = totalIncidents || severityData.reduce((sum, item) => sum + item.value, 0);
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
            <div style={{ width: 140, paddingRight: 16 }}>
              {severityData.map((item) => (
                <div key={item.name} style={{ 
                  display: 'flex', 
                  alignItems: 'center', 
                  justifyContent: 'space-between',
                  marginBottom: 8,
                  fontSize: 13
                }}>
                  <span style={{ color: SEVERITY_COLORS[item.name], fontWeight: 500 }}>
                    {item.name}
                  </span>
                  <span style={{ color: chartTextColor }}>
                    {item.value} ({Math.round(item.value / total * 100)}%)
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
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      background: tooltipBg,
                      border: `1px solid ${tooltipBorder}`,
                      borderRadius: '8px',
                      color: chartTextColor,
                    }}
                    formatter={(value) => [value, 'value']}
                    itemStyle={{ color: chartTextColor }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        <div className="chart-card chart-attacks">
          <h3 className="chart-title">Attack Types</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={attackTypeData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" />
              <XAxis type="number" stroke={chartMutedColor} fontSize={11} />
              <YAxis type="category" dataKey="name" stroke={chartMutedColor} fontSize={11} width={100} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
              />
              <Bar dataKey="value" fill="#00d4ff" radius={[0, 4, 4, 0]}>
                {attackTypeData.map((entry) => (
                  <Cell key={entry.name} fill={LABEL_COLORS[entry.name] || '#00d4ff'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card chart-risk">
          <h3 className="chart-title">Risk Score Distribution</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={riskDistributionData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" />
              <XAxis dataKey="name" stroke={chartMutedColor} fontSize={11} />
              <YAxis stroke={chartMutedColor} fontSize={11} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
              />
              <Bar dataKey="count" fill="#00d4ff" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card chart-timeline">
          <h3 className="chart-title">Hourly Activity</h3>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={hourlyData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,212,255,0.1)" />
              <XAxis dataKey="hour" stroke={chartMutedColor} fontSize={11} />
              <YAxis stroke={chartMutedColor} fontSize={11} />
              <Tooltip
                contentStyle={{
                  background: tooltipBg,
                  border: `1px solid ${tooltipBorder}`,
                  borderRadius: '8px',
                  color: chartTextColor
                }}
              />
              <Line type="monotone" dataKey="count" stroke="#00d4ff" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </section>
    </>
  );
}

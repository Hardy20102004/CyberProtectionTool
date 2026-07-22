import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { DashboardStats, Alert } from '@/types';
import { 
  ShieldAlert, 
  Activity, 
  Server, 
  Cpu, 
  AlertTriangle, 
  Lock, 
  Zap, 
  ArrowUpRight,
  TrendingUp,
  CheckCircle2
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  Tooltip, 
  BarChart, 
  Bar, 
  Cell 
} from 'recharts';

export const Dashboard: React.FC<{ onNavigate: (path: string) => void }> = ({ onNavigate }) => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);

  // Synthetic Recharts live telemetry series data
  const telemetryData = [
    { time: '12:00', benign: 840, anomalies: 12 },
    { time: '12:05', benign: 920, anomalies: 8 },
    { time: '12:10', benign: 1100, anomalies: 45 },
    { time: '12:15', benign: 980, anomalies: 18 },
    { time: '12:20', benign: 1250, anomalies: 88 },
    { time: '12:25', benign: 1040, anomalies: 24 },
    { time: '12:30', benign: 1180, anomalies: 15 },
  ];

  const mitreData = [
    { technique: 'T1059 (PS/Bash Cmd)', count: 28, color: '#ef4444' },
    { technique: 'T1003 (LSASS Dump)', count: 14, color: '#f59e0b' },
    { technique: 'T1021 (Remote RDP)', count: 19, color: '#3b82f6' },
    { technique: 'T1486 (Ransomware)', count: 5, color: '#8b5cf6' },
  ];

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [statsRes, alertsRes] = await Promise.all([
          api.get<DashboardStats>('/siem/stats'),
          api.get<Alert[]>('/siem/alerts?limit=6')
        ]);
        setStats(statsRes.data);
        setRecentAlerts(alertsRes.data);
      } catch (e) {
        console.error('Error loading dashboard data:', e);
      } finally {
        setLoading(false);
      }
    };
    fetchData();
    const interval = setInterval(fetchData, 8000);
    return () => clearInterval(interval);
  }, []);

  if (loading || !stats) {
    return (
      <div className="flex items-center justify-center h-96 font-mono text-cyan-400 animate-pulse gap-3">
        <Activity className="w-6 h-6 animate-spin" />
        <span>Synthesizing Zero Trust telemetry & AI threat indices...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Banner / Welcome */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-gradient-to-r from-cyber-card via-cyan-950/20 to-cyber-card p-6 rounded-2xl border border-cyber-border">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2">
            <Cpu className="w-6 h-6 text-cyan-400" />
            <span>AEGIS AI SOC COMMAND CENTER</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time SIEM correlation, PyTorch Autoencoder zero-day scoring, and multi-OS endpoint defense.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => onNavigate('/soar')}
            className="cyber-button text-xs font-mono py-2"
          >
            <Zap className="w-4 h-4" />
            <span>Engage SOAR Playbooks</span>
          </button>
          <button
            onClick={() => onNavigate('/copilot')}
            className="px-4 py-2 bg-purple-950/50 hover:bg-purple-900/50 border border-purple-500/40 rounded-lg text-purple-300 text-xs font-mono font-medium transition-colors flex items-center gap-2"
          >
            <ShieldAlert className="w-4 h-4" />
            <span>AI Threat Copilot</span>
          </button>
        </div>
      </div>

      {/* KPI Stat Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-panel p-5 border-l-4 border-l-red-500 flex items-center justify-between">
          <div>
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider block mb-1">
              Active Security Threats
            </span>
            <span className="text-3xl font-bold font-mono text-white">{stats.active_threats}</span>
            <span className="text-[11px] font-mono text-red-400 flex items-center gap-1 mt-1">
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>{stats.active_incidents} Under Incident Triage</span>
            </span>
          </div>
          <div className="w-12 h-12 rounded-xl bg-red-950/50 border border-red-500/30 flex items-center justify-center">
            <ShieldAlert className="w-6 h-6 text-red-400" />
          </div>
        </div>

        <div className="glass-panel p-5 border-l-4 border-l-cyan-500 flex items-center justify-between">
          <div>
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider block mb-1">
              Multi-OS Fleet Status
            </span>
            <span className="text-3xl font-bold font-mono text-white">{stats.endpoints_online} / {stats.endpoints_total}</span>
            <span className="text-[11px] font-mono text-emerald-400 flex items-center gap-1 mt-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{stats.endpoints_isolated} Hosts in Isolation</span>
            </span>
          </div>
          <div className="w-12 h-12 rounded-xl bg-cyan-950/50 border border-cyan-500/30 flex items-center justify-center">
            <Server className="w-6 h-6 text-cyan-400" />
          </div>
        </div>

        <div className="glass-panel p-5 border-l-4 border-l-purple-500 flex items-center justify-between">
          <div>
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider block mb-1">
              AI Anomaly Index
            </span>
            <span className="text-3xl font-bold font-mono text-white">{(stats.ai_anomaly_index * 100).toFixed(0)}%</span>
            <span className="text-[11px] font-mono text-purple-400 flex items-center gap-1 mt-1">
              <TrendingUp className="w-3.5 h-3.5" />
              <span>PyTorch Zero-Day Active</span>
            </span>
          </div>
          <div className="w-12 h-12 rounded-xl bg-purple-950/50 border border-purple-500/30 flex items-center justify-center">
            <Activity className="w-6 h-6 text-purple-400" />
          </div>
        </div>

        <div className="glass-panel p-5 border-l-4 border-l-emerald-500 flex items-center justify-between">
          <div>
            <span className="text-xs font-mono text-slate-400 uppercase tracking-wider block mb-1">
              Mean Time to Respond
            </span>
            <span className="text-3xl font-bold font-mono text-white">{stats.mttr_average_minutes}m</span>
            <span className="text-[11px] font-mono text-emerald-400 flex items-center gap-1 mt-1">
              <Zap className="w-3.5 h-3.5" />
              <span>SOAR Playbooks Automated</span>
            </span>
          </div>
          <div className="w-12 h-12 rounded-xl bg-emerald-950/50 border border-emerald-500/30 flex items-center justify-center">
            <Lock className="w-6 h-6 text-emerald-400" />
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 glass-panel p-6 border border-cyber-border">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold font-mono text-slate-200">Real-Time Telemetry Ingestion vs AI Anomalies</h3>
              <p className="text-xs text-slate-500">TimescaleDB hyperblock throughput across Linux, Windows, & macOS</p>
            </div>
            <span className="cyber-badge border-cyan-500/30 bg-cyan-950/30 text-cyan-400">
              Timescale 2.0
            </span>
          </div>
          
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={telemetryData}>
                <defs>
                  <linearGradient id="colorBenign" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorAnomalies" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.6}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#4b5563" fontSize={11} tickLine={false} />
                <YAxis stroke="#4b5563" fontSize={11} tickLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1f2937', borderRadius: '8px', fontSize: '12px' }} 
                />
                <Area type="monotone" dataKey="benign" stroke="#06b6d4" fillOpacity={1} fill="url(#colorBenign)" name="Benign Telemetry" />
                <Area type="monotone" dataKey="anomalies" stroke="#ef4444" fillOpacity={1} fill="url(#colorAnomalies)" name="AI High Anomalies" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel p-6 border border-cyber-border">
          <div className="mb-4">
            <h3 className="text-sm font-semibold font-mono text-slate-200">MITRE ATT&CK Matrix Distribution</h3>
            <p className="text-xs text-slate-500">Top adversarial techniques detected by ensemble engines</p>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={mitreData} layout="vertical">
                <XAxis type="number" stroke="#4b5563" fontSize={11} />
                <YAxis dataKey="technique" type="category" stroke="#9ca3af" fontSize={11} width={130} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1f2937', borderRadius: '8px', fontSize: '12px' }} 
                />
                <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                  {mitreData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Live Alerts Feed Table */}
      <div className="glass-panel p-6 border border-cyber-border">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold font-mono text-slate-200">Real-Time SIEM & AI Anomaly Alert Feed</h3>
            <p className="text-xs text-slate-500">Flagged by Isolation Forest, XGBoost, and PyTorch Zero-Day engines</p>
          </div>
          <button
            onClick={() => onNavigate('/alerts')}
            className="text-xs font-mono text-cyan-400 hover:underline flex items-center gap-1"
          >
            <span>View Full Alert Feed</span>
            <ArrowUpRight className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-cyber-border text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Severity / Score</th>
                <th className="py-3 px-4">Alert Title</th>
                <th className="py-3 px-4">MITRE Technique</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/60 text-xs font-mono">
              {recentAlerts.map((alt) => (
                <tr key={alt.id} className="hover:bg-cyber-bg/50 transition-colors">
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase font-bold ${
                        alt.severity === 'Critical' || alt.severity === 'High' 
                          ? 'bg-red-950 border border-red-500/50 text-red-400' 
                          : 'bg-amber-950 border border-amber-500/50 text-amber-400'
                      }`}>
                        {alt.severity}
                      </span>
                      <span className="text-slate-400">({alt.ai_anomaly_score})</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 font-sans font-medium text-slate-200">{alt.title}</td>
                  <td className="py-3 px-4">
                    {alt.mitre_technique_id ? (
                      <span className="bg-cyan-950/60 border border-cyan-500/30 text-cyan-300 px-2 py-0.5 rounded text-[11px]">
                        {alt.mitre_technique_id}
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="py-3 px-4">
                    <span className="text-slate-300">{alt.status}</span>
                  </td>
                  <td className="py-3 px-4 text-slate-500">
                    {new Date(alt.created_at).toLocaleTimeString()}
                  </td>
                </tr>
              ))}
              {recentAlerts.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 font-mono">
                    No active high-severity alerts detected in fleet telemetry stream.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

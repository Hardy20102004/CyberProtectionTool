import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { Alert } from '@/types';
import { useAuth } from '@/context/AuthContext';
import { AlertTriangle, ShieldAlert, ArrowUpRight, Filter, Cpu, CheckCircle2 } from 'lucide-react';
import { motion } from 'framer-motion';

export const SiemAlerts: React.FC<{ onNavigate: (path: string) => void }> = ({ onNavigate }) => {
  const { hasRole } = useAuth();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<string>('All');
  const [escalateLoading, setEscalateLoading] = useState<string | null>(null);

  const fetchAlerts = async () => {
    try {
      const url = severityFilter === 'All' 
        ? '/siem/alerts' 
        : `/siem/alerts?severity=${severityFilter}`;
      const res = await api.get<Alert[]>(url);
      setAlerts(res.data);
    } catch (e) {
      console.error('Error fetching SIEM alerts:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 6000);
    return () => clearInterval(interval);
  }, [severityFilter]);

  const handleEscalate = async (alertId: string) => {
    setEscalateLoading(alertId);
    try {
      const res = await api.post(`/siem/alerts/${alertId}/escalate`);
      await fetchAlerts();
      alert(`Alert escalated into Security Incident ${res.data.incident_code} with AI Copilot Root Cause Analysis!`);
      onNavigate('/incidents');
    } catch (e: any) {
      alert(e.response?.data?.detail || 'Escalation failed.');
    } finally {
      setEscalateLoading(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Filters */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
            <AlertTriangle className="w-6 h-6 text-red-500 animate-pulse" />
            <span>SIEM CORRELATION & AI THREAT FEED</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time anomaly scoring by Isolation Forest, XGBoost, and PyTorch behavioral neural models.
          </p>
        </div>

        <div className="flex items-center gap-2 bg-cyber-card border border-cyber-border p-1.5 rounded-xl font-mono text-xs">
          <Filter className="w-4 h-4 text-slate-400 ml-2" />
          {['All', 'Critical', 'High', 'Medium', 'Low'].map((sev) => (
            <button
              key={sev}
              onClick={() => { setLoading(true); setSeverityFilter(sev); }}
              className={`px-3 py-1.5 rounded-lg transition-colors ${
                severityFilter === sev
                  ? 'bg-cyan-500 text-black font-bold shadow-md shadow-cyan-500/20'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Alerts Table */}
      <div className="glass-panel p-6 border border-cyber-border">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-cyber-border text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Severity / AI Score</th>
                <th className="py-3 px-4">Alert Title & Description</th>
                <th className="py-3 px-4">MITRE ATT&CK TTP</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Investigation Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/60 text-xs font-mono">
              {alerts.map((alt) => (
                <tr key={alt.id} className="hover:bg-cyber-bg/50 transition-colors">
                  <td className="py-4 px-4">
                    <div className="flex flex-col gap-1">
                      <span className={`px-2.5 py-0.5 rounded text-[10px] uppercase font-bold w-max ${
                        alt.severity === 'Critical' ? 'bg-red-950 border border-red-500 text-red-400 animate-pulse' :
                        alt.severity === 'High' ? 'bg-amber-950 border border-amber-500/50 text-amber-400' :
                        'bg-blue-950 border border-blue-500/50 text-blue-300'
                      }`}>
                        {alt.severity}
                      </span>
                      <div className="flex items-center gap-1 text-[11px] text-slate-400">
                        <Cpu className="w-3 h-3 text-cyan-400" />
                        <span>Score: {alt.ai_anomaly_score}</span>
                      </div>
                    </div>
                  </td>
                  <td className="py-4 px-4 font-sans max-w-md">
                    <p className="font-semibold text-slate-100 text-sm">{alt.title}</p>
                    <p className="text-xs text-slate-400 font-mono mt-1 line-clamp-2">{alt.description}</p>
                  </td>
                  <td className="py-4 px-4">
                    {alt.mitre_technique_id ? (
                      <div className="flex flex-col gap-1">
                        <span className="bg-cyan-950/60 border border-cyan-500/30 text-cyan-300 px-2 py-0.5 rounded text-[11px] w-max font-bold">
                          {alt.mitre_technique_id}
                        </span>
                        <span className="text-[10px] text-slate-500">{alt.mitre_tactic || 'Execution'}</span>
                      </div>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="py-4 px-4">
                    <span className={`px-2 py-1 rounded text-[10px] font-bold ${
                      alt.status === 'NEW' ? 'bg-red-950 text-red-300 border border-red-500/40' :
                      alt.status === 'INVESTIGATING' ? 'bg-amber-950 text-amber-300 border border-amber-500/40' :
                      'bg-emerald-950 text-emerald-300'
                    }`}>
                      {alt.status}
                    </span>
                  </td>
                  <td className="py-4 px-4 text-right">
                    {alt.status === 'NEW' ? (
                      <button
                        onClick={() => handleEscalate(alt.id)}
                        disabled={!hasRole(['SOC_Lead']) || escalateLoading === alt.id}
                        className="cyber-button text-[11px] py-1.5 px-3 font-mono disabled:opacity-40"
                        title={!hasRole(['SOC_Lead']) ? 'Requires SOC Lead role' : 'Escalate to active Incident with AI Root Cause Analysis'}
                      >
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>{escalateLoading === alt.id ? 'Escalating...' : 'Escalate to Incident'}</span>
                      </button>
                    ) : (
                      <span className="text-[11px] text-slate-500 italic">Under Investigation</span>
                    )}
                  </td>
                </tr>
              ))}
              {alerts.length === 0 && !loading && (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-500 font-mono">
                    No SIEM alerts matching severity filter.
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

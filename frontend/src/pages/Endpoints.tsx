import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { Endpoint } from '@/types';
import { useAuth } from '@/context/AuthContext';
import { Server, ShieldAlert, CheckCircle2, AlertTriangle, Lock, RefreshCw, Terminal } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

export const Endpoints: React.FC = () => {
  const { hasRole } = useAuth();
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedForIsolation, setSelectedForIsolation] = useState<Endpoint | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  const fetchEndpoints = async () => {
    try {
      const res = await api.get<Endpoint[]>('/endpoints/');
      setEndpoints(res.data);
    } catch (e) {
      console.error('Error fetching endpoints:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEndpoints();
    const interval = setInterval(fetchEndpoints, 6000);
    return () => clearInterval(interval);
  }, []);

  const handleIsolateHost = async (endpoint: Endpoint) => {
    setActionLoading(true);
    try {
      await api.post(`/endpoints/${endpoint.id}/isolate`);
      await fetchEndpoints();
      setSelectedForIsolation(null);
    } catch (e: any) {
      alert(e.response?.data?.detail || 'Host isolation action failed.');
    } finally {
      setActionLoading(false);
    }
  };

  const getOsBadgeColor = (os: string) => {
    if (os === 'Linux') return 'bg-amber-950/60 border-amber-500/40 text-amber-300';
    if (os === 'Windows') return 'bg-blue-950/60 border-blue-500/40 text-blue-300';
    return 'bg-purple-950/60 border-purple-500/40 text-purple-300';
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
            <Server className="w-6 h-6 text-cyan-400" />
            <span>MULTI-OS ENDPOINT FLEET (ZERO TRUST)</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time mTLS keepalives across Linux eBPF, Windows ETW/Sysmon, and macOS ESF sensors.
          </p>
        </div>
        <button
          onClick={() => { setLoading(true); fetchEndpoints(); }}
          className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-xs font-mono text-cyan-400 hover:border-cyan-500/40 flex items-center gap-2"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Fleet</span>
        </button>
      </div>

      {/* Fleet Table */}
      <div className="glass-panel p-6 border border-cyber-border overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-cyber-border text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Hostname / OS</th>
                <th className="py-3 px-4">IP Address</th>
                <th className="py-3 px-4">Agent Version</th>
                <th className="py-3 px-4">Heartbeat Status</th>
                <th className="py-3 px-4">Containment State</th>
                <th className="py-3 px-4 text-right">Emergency Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/60 text-xs font-mono">
              {endpoints.map((ep) => (
                <tr key={ep.id} className="hover:bg-cyber-bg/50 transition-colors">
                  <td className="py-4 px-4 font-sans font-semibold text-slate-200">
                    <div className="flex items-center gap-2">
                      <span>{ep.hostname}</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${getOsBadgeColor(ep.os_type)}`}>
                        {ep.os_type}
                      </span>
                    </div>
                    <span className="text-[10px] text-slate-500 block font-mono mt-0.5">{ep.os_version}</span>
                  </td>
                  <td className="py-4 px-4 text-slate-300">{ep.ip_address}</td>
                  <td className="py-4 px-4 text-slate-400">{ep.agent_version}</td>
                  <td className="py-4 px-4">
                    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold ${
                      ep.status === 'ONLINE' 
                        ? 'bg-emerald-950/60 border border-emerald-500/40 text-emerald-300' 
                        : 'bg-red-950/60 border border-red-500/40 text-red-400'
                    }`}>
                      <span className={`w-2 h-2 rounded-full ${ep.status === 'ONLINE' ? 'bg-emerald-400 animate-pulse' : 'bg-red-500'}`} />
                      <span>{ep.status}</span>
                    </span>
                  </td>
                  <td className="py-4 px-4">
                    {ep.isolation_status === 'ISOLATED' ? (
                      <span className="inline-flex items-center gap-1 bg-red-950 text-red-400 border border-red-500 px-2.5 py-1 rounded-lg text-[11px] font-bold animate-pulse">
                        <Lock className="w-3.5 h-3.5" />
                        <span>ISOLATED (mTLS ONLY)</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <CheckCircle2 className="w-4 h-4" />
                        <span>NORMAL</span>
                      </span>
                    )}
                  </td>
                  <td className="py-4 px-4 text-right">
                    {ep.isolation_status !== 'ISOLATED' ? (
                      <button
                        onClick={() => setSelectedForIsolation(ep)}
                        disabled={!hasRole(['SOC_Lead'])}
                        className="cyber-button-danger text-[11px] py-1.5 px-3 font-mono disabled:opacity-40 disabled:cursor-not-allowed"
                        title={!hasRole(['SOC_Lead']) ? 'Requires SOC Lead or SuperAdmin privileges' : 'Emergency Host Containment'}
                      >
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>Isolate Host</span>
                      </button>
                    ) : (
                      <span className="text-[11px] text-red-400 font-mono italic">Quarantine Engaged</span>
                    )}
                  </td>
                </tr>
              ))}
              {endpoints.length === 0 && !loading && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-slate-500 font-mono">
                    No active agents connected. Run python3 agents/agent_runner.py to simulate fleet keepalives.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Host Isolation Confirmation Modal */}
      <AnimatePresence>
        {selectedForIsolation && (
          <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="max-w-md w-full glass-panel-glow p-6 border border-red-500/60"
            >
              <div className="flex items-center gap-3 text-red-400 mb-4">
                <ShieldAlert className="w-8 h-8 shrink-0 animate-bounce" />
                <div>
                  <h3 className="text-lg font-bold font-mono">CONFIRM EMERGENCY ISOLATION</h3>
                  <p className="text-xs text-slate-400">Target Host: {selectedForIsolation.hostname} ({selectedForIsolation.ip_address})</p>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed font-sans mb-6">
                Executing host isolation will lock down all external network interfaces and sever lateral RDP/SMB connections instantly, retaining only the encrypted AEGIS mTLS command channel. Proceed with containment?
              </p>

              <div className="flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setSelectedForIsolation(null)}
                  className="px-4 py-2 bg-cyber-bg border border-cyber-border hover:bg-cyber-card rounded-lg text-xs font-mono text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => handleIsolateHost(selectedForIsolation)}
                  disabled={actionLoading}
                  className="cyber-button-danger text-xs font-mono py-2 px-5"
                >
                  {actionLoading ? 'Dispatched to Agent Queue...' : 'CONFIRM ISOLATION'}
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
};

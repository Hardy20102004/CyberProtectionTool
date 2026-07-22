import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { SoarExecution, Endpoint } from '@/types';
import { useAuth } from '@/context/AuthContext';
import { Zap, ShieldAlert, Play, CheckCircle2, XCircle, Clock, Server, Terminal } from 'lucide-react';
import { motion } from 'framer-motion';

export const SoarPlaybooks: React.FC = () => {
  const { hasRole } = useAuth();
  const [executions, setExecutions] = useState<SoarExecution[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [selectedPlaybook, setSelectedPlaybook] = useState<string>('Host-Isolation-Zero-Day');
  const [targetEndpointId, setTargetEndpointId] = useState<string>('');
  const [pidParam, setPidParam] = useState<string>('4444');
  const [loading, setLoading] = useState(true);
  const [triggering, setTriggering] = useState(false);

  const fetchData = async () => {
    try {
      const [epsRes] = await Promise.all([
        api.get<Endpoint[]>('/endpoints/')
      ]);
      setEndpoints(epsRes.data);
      if (epsRes.data.length > 0 && !targetEndpointId) {
        setTargetEndpointId(epsRes.data[0].id);
      }
    } catch (e) {
      console.error('Error loading SOAR data:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const playbooks = [
    {
      name: 'Host-Isolation-Zero-Day',
      action: 'ISOLATE_HOST',
      description: 'Cuts external network & lateral SMB/RDP access immediately, preserving only AEGIS mTLS channel.',
      icon: ShieldAlert,
      color: 'from-red-600 to-rose-700'
    },
    {
      name: 'Terminate-Rogue-Process',
      action: 'TERMINATE_PID',
      description: 'Sends emergency kill command for suspicious process IDs (e.g. procdump or encoded PowerShell).',
      icon: Terminal,
      color: 'from-amber-600 to-orange-700'
    },
    {
      name: 'Block-Perimeter-C2-IP',
      action: 'BLOCK_C2_IP',
      description: 'Pushes IP drop rules across Nginx Edge Gateway and corporate perimeter firewalls.',
      icon: Zap,
      color: 'from-cyan-600 to-blue-700'
    }
  ];

  const handleExecutePlaybook = async (pb: typeof playbooks[0]) => {
    if (!targetEndpointId && pb.action !== 'BLOCK_C2_IP') {
      alert('Please select a target endpoint from the fleet.');
      return;
    }
    setTriggering(true);
    try {
      const res = await api.post<SoarExecution>('/soar/playbooks/execute', {
        playbook_name: pb.name,
        action_type: pb.action,
        target_endpoint_id: targetEndpointId || endpoints[0]?.id,
        parameters: pb.action === 'TERMINATE_PID' ? { pid: pidParam } : { reason: `SOAR Playbook ${pb.name} executed by SOC.` }
      });
      setExecutions((prev) => [res.data, ...prev]);
      alert(`Playbook ${pb.name} executed successfully! Check audit logs below.`);
    } catch (e: any) {
      alert(e.response?.data?.detail || 'Playbook execution failed.');
    } finally {
      setTriggering(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
          <Zap className="w-6 h-6 text-emerald-400" />
          <span>SOAR SECURITY ORCHESTRATION & AUTOMATION</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          One-click emergency response playbooks and real-time remote command dispatch over encrypted mTLS agent queues.
        </p>
      </div>

      {/* Target Selector & Playbooks Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {playbooks.map((pb) => {
          const Icon = pb.icon;
          return (
            <div key={pb.name} className="glass-panel p-6 border border-cyber-border flex flex-col justify-between space-y-6">
              <div>
                <div className="flex items-center justify-between mb-4">
                  <div className={`w-10 h-10 rounded-xl bg-gradient-to-br ${pb.color} flex items-center justify-center shadow-lg`}>
                    <Icon className="w-5 h-5 text-white" />
                  </div>
                  <span className="cyber-badge bg-cyber-bg text-slate-300 border-cyber-border">
                    {pb.action}
                  </span>
                </div>

                <h3 className="font-mono font-bold text-slate-100 text-base">{pb.name}</h3>
                <p className="text-xs text-slate-400 font-sans mt-2 leading-relaxed">{pb.description}</p>

                {pb.action === 'TERMINATE_PID' && (
                  <div className="mt-4">
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">Target Process ID (PID)</label>
                    <input
                      type="text"
                      value={pidParam}
                      onChange={(e) => setPidParam(e.target.value)}
                      className="w-full bg-cyber-bg border border-cyber-border rounded px-3 py-1.5 text-xs font-mono text-cyan-300"
                    />
                  </div>
                )}
              </div>

              <div className="pt-4 border-t border-cyber-border/80 space-y-3">
                {pb.action !== 'BLOCK_C2_IP' && (
                  <div>
                    <label className="block text-[10px] font-mono text-slate-500 uppercase tracking-wider mb-1">Target Host</label>
                    <select
                      value={targetEndpointId}
                      onChange={(e) => setTargetEndpointId(e.target.value)}
                      className="w-full bg-cyber-bg border border-cyber-border rounded px-2.5 py-1.5 text-xs font-mono text-slate-200"
                    >
                      {endpoints.map((ep) => (
                        <option key={ep.id} value={ep.id}>{ep.hostname} ({ep.os_type} - {ep.ip_address})</option>
                      ))}
                    </select>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => handleExecutePlaybook(pb)}
                  disabled={triggering || !hasRole(['SOC_Lead'])}
                  className="w-full cyber-button text-xs py-2.5 font-mono tracking-wider uppercase disabled:opacity-40"
                >
                  <Play className="w-4 h-4 fill-current" />
                  <span>{triggering ? 'Executing...' : 'Trigger Playbook'}</span>
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Execution Audit Log Table */}
      <div className="glass-panel p-6 border border-cyber-border">
        <h3 className="text-sm font-semibold font-mono text-slate-200 mb-4">SOAR Execution & Containment Audit Trail</h3>
        
        <div className="space-y-4 font-mono text-xs">
          {executions.map((ex) => (
            <div key={ex.id} className="p-4 bg-cyber-bg/80 border border-cyber-border rounded-xl space-y-2">
              <div className="flex items-center justify-between border-b border-cyber-border/60 pb-2">
                <div className="flex items-center gap-2">
                  <span className="font-bold text-cyan-400">{ex.playbook_name}</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 text-[10px] uppercase font-bold">
                    {ex.status}
                  </span>
                </div>
                <span className="text-slate-500 text-[11px]">{new Date(ex.started_at).toLocaleString()}</span>
              </div>
              
              <div className="space-y-1 text-slate-300">
                {ex.execution_logs.map((log, idx) => (
                  <div key={idx} className="flex items-start gap-2">
                    <span className="text-slate-600 select-none">&gt;</span>
                    <span>{log}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
          {executions.length === 0 && (
            <p className="text-slate-500 text-center py-6">No recent SOAR playbook executions in audit log.</p>
          )}
        </div>
      </div>
    </div>
  );
};

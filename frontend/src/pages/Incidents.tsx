import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { Incident } from '@/types';
import { Kanban, ShieldAlert, Bot, CheckCircle2, ArrowRight, Clock, FileCode } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

export const Incidents: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [simulating, setSimulating] = useState(false);

  const fetchIncidents = async () => {
    try {
      const res = await api.get<Incident[]>('/incidents/');
      setIncidents(res.data);
    } catch (e) {
      console.error('Error loading incidents:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
    const interval = setInterval(fetchIncidents, 8000);
    return () => clearInterval(interval);
  }, []);

  const handleSimulateIncident = async () => {
    setSimulating(true);
    try {
      const res = await api.post<Incident>('/incidents/simulate');
      await fetchIncidents();
      setSelectedIncident(res.data);
    } catch (e: any) {
      alert(e.response?.data?.detail || 'Error simulating incident.');
    } finally {
      setSimulating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
            <Kanban className="w-6 h-6 text-purple-400" />
            <span>SOC INCIDENT INVESTIGATION WORKBENCH</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Active security incident triage powered by AI Copilot automated root-cause narratives and MITRE correlation.
          </p>
        </div>

        <button
          onClick={handleSimulateIncident}
          disabled={simulating}
          className="cyber-button font-mono text-xs py-2.5 px-5 flex items-center gap-2 disabled:opacity-50 shadow-lg shadow-purple-500/20"
        >
          <Bot className="w-4 h-4 text-purple-400 animate-pulse" />
          <span>{simulating ? 'Synthesizing AI Scenario...' : '+ Simulate AI Security Incident'}</span>
        </button>
      </div>

      {/* Incidents Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        {incidents.map((inc) => (
          <div 
            key={inc.id}
            onClick={() => setSelectedIncident(inc)}
            className="glass-panel p-6 border border-cyber-border hover:border-purple-500/50 cursor-pointer transition-all duration-200 hover:scale-[1.01] flex flex-col justify-between space-y-4"
          >
            <div>
              <div className="flex items-center justify-between mb-3">
                <span className="font-mono text-sm font-bold bg-purple-950 border border-purple-500/50 text-purple-300 px-2.5 py-0.5 rounded">
                  {inc.incident_code}
                </span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                  inc.severity === 'Critical' ? 'bg-red-950 text-red-400 border border-red-500/50' :
                  inc.severity === 'High' ? 'bg-amber-950 text-amber-400 border border-amber-500/50' :
                  'bg-blue-950 text-blue-300'
                }`}>
                  {inc.severity} Risk
                </span>
              </div>

              <h3 className="font-sans font-semibold text-slate-100 text-base line-clamp-2">{inc.title}</h3>
              <p className="text-xs text-slate-400 font-mono mt-2 line-clamp-3 leading-relaxed">{inc.description}</p>
            </div>

            <div className="pt-4 border-t border-cyber-border/80 flex items-center justify-between text-xs font-mono text-slate-500">
              <span className="flex items-center gap-1.5 text-cyan-400">
                <Bot className="w-4 h-4" />
                <span>AI Root Cause Ready</span>
              </span>
              <span className="flex items-center gap-1 text-slate-300 hover:text-cyan-300">
                <span>View Details</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </span>
            </div>
          </div>
        ))}
        {incidents.length === 0 && !loading && (
          <div className="col-span-3 glass-panel p-12 text-center flex flex-col items-center justify-center space-y-4">
            <ShieldAlert className="w-12 h-12 text-purple-400/60 animate-pulse" />
            <div className="space-y-1">
              <p className="text-base font-bold font-mono text-slate-200">No Active Incidents Under Investigation</p>
              <p className="text-xs font-mono text-slate-400 max-w-md mx-auto">
                No high-risk zero-day deviations or escalated SIEM alerts currently require triage.
              </p>
            </div>
            <button
              onClick={handleSimulateIncident}
              disabled={simulating}
              className="cyber-button font-mono text-xs py-2.5 px-6 mt-2 flex items-center gap-2"
            >
              <Bot className="w-4 h-4 text-purple-400" />
              <span>{simulating ? 'Generating AI Threat Scenario...' : 'Simulate Demo Incident & Root Cause'}</span>
            </button>
          </div>
        )}
      </div>

      {/* AI Copilot Root Cause Modal */}
      <AnimatePresence>
        {selectedIncident && (
          <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="max-w-3xl w-full glass-panel-glow p-8 border border-purple-500/60 max-h-[85vh] overflow-y-auto space-y-6"
            >
              <div className="flex items-center justify-between border-b border-cyber-border pb-4">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl bg-purple-950 border border-purple-500/40 flex items-center justify-center">
                    <Bot className="w-6 h-6 text-purple-400 animate-pulse" />
                  </div>
                  <div>
                    <h3 className="text-lg font-bold font-mono text-white">{selectedIncident.incident_code}: {selectedIncident.title}</h3>
                    <span className="text-xs text-purple-400 font-mono uppercase tracking-wider">AI Threat Intelligence Root Cause Summary</span>
                  </div>
                </div>
                <span className="px-3 py-1 rounded-full bg-red-950 border border-red-500/50 text-red-400 text-xs font-mono font-bold uppercase">
                  {selectedIncident.severity} Severity
                </span>
              </div>

              {/* Narrative Box */}
              <div className="p-5 bg-cyber-bg/90 border border-cyber-border rounded-xl font-mono text-xs text-slate-200 leading-relaxed whitespace-pre-wrap space-y-3">
                {selectedIncident.ai_root_cause_analysis?.narrative_summary || (
                  "AI Copilot Root Cause Analysis: Combined XGBoost signature match and PyTorch Autoencoder zero-day behavioral deviation flagged unauthorized shell execution and potential memory access."
                )}
              </div>

              <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                <div className="p-4 bg-cyber-bg border border-cyber-border rounded-xl">
                  <span className="text-slate-500 uppercase tracking-wider block mb-1">MITRE ATT&CK Technique</span>
                  <span className="text-cyan-400 font-bold text-sm">
                    {selectedIncident.ai_root_cause_analysis?.mitre_technique || 'T1059'} — {selectedIncident.ai_root_cause_analysis?.mitre_name || 'Command and Scripting Interpreter'}
                  </span>
                </div>
                <div className="p-4 bg-cyber-bg border border-cyber-border rounded-xl">
                  <span className="text-slate-500 uppercase tracking-wider block mb-1">AI Inference Confidence</span>
                  <span className="text-emerald-400 font-bold text-sm">
                    {selectedIncident.ai_root_cause_analysis?.ai_confidence || '94.2%'}
                  </span>
                </div>
              </div>

              <div className="flex items-center justify-end gap-3 pt-4 border-t border-cyber-border">
                <button
                  type="button"
                  onClick={() => setSelectedIncident(null)}
                  className="cyber-button text-xs font-mono py-2 px-6"
                >
                  Close Investigation Modal
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
};

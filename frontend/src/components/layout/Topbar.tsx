import React, { useState, useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { ShieldAlert, Bell, ShieldCheck, Cpu, LogOut, Radio } from 'lucide-react';
import { api } from '@/services/api';
import { DashboardStats } from '@/types';

export const Topbar: React.FC = () => {
  const { role, email, logout } = useAuth();
  const [stats, setStats] = useState<DashboardStats | null>(null);

  useEffect(() => {
    const fetchStats = async () => {
      try {
        const res = await api.get<DashboardStats>('/siem/stats');
        setStats(res.data);
      } catch (e) {
        console.error('Error fetching header KPIs:', e);
      }
    };
    fetchStats();
    const interval = setInterval(fetchStats, 10000);
    return () => clearInterval(interval);
  }, []);

  return (
    <header className="h-16 bg-cyber-card/90 backdrop-blur-lg border-b border-cyber-border px-6 flex items-center justify-between z-30 sticky top-0">
      {/* Left: Brand / System Status */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/30 animate-pulse-fast">
            <ShieldAlert className="w-5 h-5 text-white" />
          </div>
          <div>
            <span className="font-mono font-bold tracking-wider text-lg bg-gradient-to-r from-cyan-400 via-blue-400 to-emerald-400 bg-clip-text text-transparent">
              AEGIS AI
            </span>
            <span className="text-[10px] block font-mono text-cyan-400 tracking-widest uppercase">
              Zero Trust SOC v2.0
            </span>
          </div>
        </div>

        <div className="hidden md:flex items-center gap-2 ml-6 px-3 py-1 bg-cyber-bg border border-cyber-border rounded-full text-xs font-mono">
          <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
          <span className="text-slate-300">mTLS Zero Trust Enforced</span>
        </div>
      </div>

      {/* Middle: Live DEFCON & Threat Meters */}
      {stats && (
        <div className="hidden lg:flex items-center gap-6 font-mono text-xs">
          <div className="flex items-center gap-2 bg-red-950/40 border border-red-500/40 px-3 py-1.5 rounded-lg">
            <span className="text-red-400 font-semibold uppercase tracking-wider">DEFCON 2</span>
            <span className="bg-red-600 text-white px-1.5 py-0.5 rounded text-[10px]">
              {stats.active_threats} ACTIVE THREATS
            </span>
          </div>

          <div className="flex items-center gap-2 bg-cyber-bg border border-cyber-border px-3 py-1.5 rounded-lg">
            <span className="text-slate-400">AI Anomaly Index:</span>
            <span className={`font-bold ${stats.ai_anomaly_index > 0.6 ? 'text-amber-400' : 'text-emerald-400'}`}>
              {(stats.ai_anomaly_index * 100).toFixed(0)}%
            </span>
          </div>
        </div>
      )}

      {/* Right: User Role Badge & Logout */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 bg-cyber-bg px-3 py-1.5 rounded-lg border border-cyber-border">
          <div className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
          <div className="text-right">
            <p className="text-xs font-semibold text-slate-200 truncate max-w-[140px]">{email}</p>
            <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase tracking-wide block">
              {role}
            </span>
          </div>
        </div>

        <button
          onClick={logout}
          title="Terminate Zero Trust Session"
          className="p-2 text-slate-400 hover:text-red-400 hover:bg-red-950/30 rounded-lg transition-colors border border-transparent hover:border-red-500/30"
        >
          <LogOut className="w-5 h-5" />
        </button>
      </div>
    </header>
  );
};

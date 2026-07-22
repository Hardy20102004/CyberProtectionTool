import React from 'react';
import { 
  LayoutDashboard, 
  Server, 
  AlertTriangle, 
  Kanban, 
  Zap, 
  FileCode, 
  Bot, 
  ShieldCheck 
} from 'lucide-react';

interface SidebarProps {
  currentPath: string;
  onNavigate: (path: string) => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ currentPath, onNavigate }) => {
  const navItems = [
    { name: 'SOC Command Center', path: '/', icon: LayoutDashboard, badge: 'Live' },
    { name: 'Multi-OS Endpoints', path: '/endpoints', icon: Server },
    { name: 'SIEM Correlation Alerts', path: '/alerts', icon: AlertTriangle, badge: 'AI' },
    { name: 'Incident Investigation', path: '/incidents', icon: Kanban },
    { name: 'SOAR Automation Playbooks', path: '/soar', icon: Zap },
    { name: 'Digital Forensics & YARA', path: '/forensics', icon: FileCode },
    { name: 'AI Threat Copilot', path: '/copilot', icon: Bot, badge: 'v2' },
  ];

  return (
    <aside className="w-64 bg-cyber-card/95 border-r border-cyber-border flex flex-col justify-between p-4 h-[calc(100vh-4rem)] sticky top-16 select-none">
      <div className="space-y-1">
        <div className="px-3 py-2 text-[10px] font-mono uppercase tracking-widest text-slate-500 font-semibold">
          Defense-in-Depth Modules
        </div>
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = currentPath === item.path;
          return (
            <button
              key={item.path}
              onClick={() => onNavigate(item.path)}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg font-medium text-sm transition-all duration-150 ${
                isActive
                  ? 'bg-gradient-to-r from-cyan-500/20 to-blue-500/10 text-cyan-400 border border-cyan-500/30 shadow-[0_0_15px_rgba(6,182,212,0.1)]'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-cyber-bg/60 border border-transparent'
              }`}
            >
              <div className="flex items-center gap-3">
                <Icon className={`w-5 h-5 ${isActive ? 'text-cyan-400 animate-pulse' : 'text-slate-500'}`} />
                <span>{item.name}</span>
              </div>
              {item.badge && (
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                  isActive ? 'bg-cyan-500 text-black' : 'bg-cyber-bg text-slate-400 border border-cyber-border'
                }`}>
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="p-3 bg-cyber-bg/80 border border-cyber-border rounded-xl">
        <div className="flex items-center gap-2 mb-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <span className="text-xs font-semibold text-slate-200">Zero Trust Policy</span>
        </div>
        <p className="text-[11px] text-slate-400 leading-relaxed">
          mTLS identity verification active. Any unauthorized API access will auto-trigger host quarantine.
        </p>
      </div>
    </aside>
  );
};

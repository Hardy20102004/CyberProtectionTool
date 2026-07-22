import React, { useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { ShieldAlert, Lock, Mail, KeyRound, ArrowRight, ShieldCheck, Cpu } from 'lucide-react';
import { motion } from 'framer-motion';

export const Login: React.FC<{ onSuccess: () => void }> = ({ onSuccess }) => {
  const { login, mfaRequired } = useAuth();
  const [email, setEmail] = useState('lead@aegis-ai.gov');
  const [password, setPassword] = useState('AegisSuperAdmin#2026');
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await login(email, password, mfaCode || undefined);
      if (!res.mfa_required) {
        onSuccess();
      }
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Authentication failed under Zero Trust policy.');
    } finally {
      setLoading(false);
    }
  };

  const setDemoCredentials = (roleEmail: string, pass: string) => {
    setEmail(roleEmail);
    setPassword(pass);
    setError(null);
  };

  return (
    <div className="min-h-screen bg-cyber-bg flex items-center justify-center p-4 relative overflow-hidden">
      {/* Background Neon Cyber Grid & Glowing Orbs */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(6,182,212,0.15),rgba(255,255,255,0))] pointer-events-none" />
      <div className="absolute -top-40 -left-40 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-blue-600/10 rounded-full blur-3xl pointer-events-none" />

      <motion.div
        initial={{ opacity: 0, scale: 0.95, y: 20 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ duration: 0.3 }}
        className="max-w-md w-full glass-panel-glow p-8 relative z-10 border border-cyan-500/30"
      >
        <div className="text-center mb-8">
          <div className="w-14 h-14 bg-gradient-to-br from-cyan-500 to-blue-600 rounded-2xl flex items-center justify-center mx-auto mb-4 shadow-lg shadow-cyan-500/40">
            <ShieldAlert className="w-8 h-8 text-white animate-pulse" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white font-mono">
            AEGIS AI PLATFORM
          </h1>
          <p className="text-xs text-cyan-400 font-mono uppercase tracking-widest mt-1">
            Zero Trust Enterprise Command Center
          </p>
        </div>

        {error && (
          <div className="mb-6 p-3 bg-red-950/60 border border-red-500/50 rounded-lg text-red-300 text-xs font-mono flex items-center gap-2">
            <Lock className="w-4 h-4 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleLogin} className="space-y-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 uppercase tracking-wider mb-1.5">
              Zero Trust Identity (Email)
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-cyber-bg/90 border border-cyber-border rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 transition-colors font-mono"
                placeholder="commander@aegis-ai.gov"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 uppercase tracking-wider mb-1.5">
              Cryptographic Passphrase
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-cyber-bg/90 border border-cyber-border rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 transition-colors font-mono"
                placeholder="••••••••••••••••"
              />
            </div>
          </div>

          {mfaRequired && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              className="pt-2"
            >
              <label className="block text-xs font-mono text-cyan-400 uppercase tracking-wider mb-1.5 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" />
                <span>MFA TOTP Authenticator Code</span>
              </label>
              <input
                type="text"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="w-full bg-cyan-950/30 border border-cyan-500/50 rounded-lg px-4 py-2.5 text-center tracking-widest text-lg font-mono text-cyan-300 focus:outline-none focus:border-cyan-400"
                placeholder="123456"
                maxLength={6}
              />
            </motion.div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full cyber-button mt-6 py-3 font-semibold tracking-wider uppercase font-mono shadow-cyan-500/40"
          >
            {loading ? (
              <span className="animate-pulse">Validating Zero Trust Token...</span>
            ) : (
              <>
                <span>Establish Secure Session</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </form>

        {/* Quick Demo Credentials Switcher */}
        <div className="mt-8 pt-6 border-t border-cyber-border/80">
          <p className="text-[11px] font-mono text-slate-500 text-center uppercase tracking-wider mb-3">
            High-Security Demo Accounts
          </p>
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => setDemoCredentials('lead@aegis-ai.gov', 'AegisSuperAdmin#2026')}
              className="px-2 py-1.5 bg-cyber-bg/80 hover:bg-cyan-950/40 border border-cyber-border hover:border-cyan-500/40 rounded text-[10px] font-mono text-slate-300 transition-colors"
            >
              SOC Lead
            </button>
            <button
              type="button"
              onClick={() => setDemoCredentials('analyst@aegis-ai.gov', 'AegisAnalyst#2026')}
              className="px-2 py-1.5 bg-cyber-bg/80 hover:bg-blue-950/40 border border-cyber-border hover:border-blue-500/40 rounded text-[10px] font-mono text-slate-300 transition-colors"
            >
              Analyst
            </button>
            <button
              type="button"
              onClick={() => setDemoCredentials('forensics@aegis-ai.gov', 'AegisForensic#2026')}
              className="px-2 py-1.5 bg-cyber-bg/80 hover:bg-purple-950/40 border border-cyber-border hover:border-purple-500/40 rounded text-[10px] font-mono text-slate-300 transition-colors"
            >
              Forensics
            </button>
          </div>
        </div>
      </motion.div>
    </div>
  );
};

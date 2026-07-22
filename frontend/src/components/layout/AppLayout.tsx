import React, { useState, useEffect } from 'react';
import { Topbar } from './Topbar';
import { Sidebar } from './Sidebar';
import { motion, AnimatePresence } from 'framer-motion';
import { wsService } from '@/services/websocket';

interface AppLayoutProps {
  children: React.ReactNode;
  currentPath: string;
  onNavigate: (path: string) => void;
}

export const AppLayout: React.FC<AppLayoutProps> = ({ children, currentPath, onNavigate }) => {
  const [liveAlertNotification, setLiveAlertNotification] = useState<string | null>(null);

  useEffect(() => {
    wsService.connect();
    const unsubscribe = wsService.subscribe((data) => {
      if (data.type === 'NEW_ALERT') {
        const alt = data.alert;
        setLiveAlertNotification(`[LIVE SIEM ALERT] ${alt.title} (${alt.severity}) - Score: ${alt.ai_anomaly_score}`);
        setTimeout(() => setLiveAlertNotification(null), 6000);
      } else if (data.type === 'NEW_INCIDENT') {
        const inc = data.incident;
        setLiveAlertNotification(`[CRITICAL INCIDENT ESCALATION] ${inc.incident_code}: ${inc.title}`);
        setTimeout(() => setLiveAlertNotification(null), 8000);
      }
    });

    return () => {
      unsubscribe();
      wsService.disconnect();
    };
  }, []);

  return (
    <div className="min-h-screen bg-cyber-bg flex flex-col font-sans">
      <Topbar />

      <div className="flex flex-1">
        <Sidebar currentPath={currentPath} onNavigate={onNavigate} />

        <main className="flex-1 p-6 overflow-y-auto max-h-[calc(100vh-4rem)] relative">
          {/* Live WebSocket Notification Toast */}
          <AnimatePresence>
            {liveAlertNotification && (
              <motion.div
                initial={{ opacity: 0, y: -20, scale: 0.95 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -20, scale: 0.95 }}
                className="fixed top-20 right-8 z-50 bg-red-950/90 border border-red-500 text-red-200 px-4 py-3 rounded-xl shadow-2xl shadow-red-600/30 flex items-center gap-3 max-w-md font-mono text-xs backdrop-blur-md"
              >
                <div className="w-3 h-3 rounded-full bg-red-500 animate-ping shrink-0" />
                <span>{liveAlertNotification}</span>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Animated Page Content */}
          <AnimatePresence mode="wait">
            <motion.div
              key={currentPath}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              transition={{ duration: 0.2 }}
            >
              {children}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
};

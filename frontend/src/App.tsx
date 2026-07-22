import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from '@/context/AuthContext';
import { AppLayout } from '@/components/layout/AppLayout';
import { Login } from '@/pages/Login';
import { Dashboard } from '@/pages/Dashboard';
import { Endpoints } from '@/pages/Endpoints';
import { SiemAlerts } from '@/pages/SiemAlerts';
import { Incidents } from '@/pages/Incidents';
import { SoarPlaybooks } from '@/pages/SoarPlaybooks';
import { Forensics } from '@/pages/Forensics';
import { AiCopilot } from '@/pages/AiCopilot';

const ProtectedRouter: React.FC = () => {
  const { isAuthenticated } = useAuth();
  const [currentPath, setCurrentPath] = useState<string>(() => {
    return window.location.pathname || '/';
  });

  useEffect(() => {
    const handlePopState = () => {
      setCurrentPath(window.location.pathname || '/');
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const navigate = (path: string) => {
    window.history.pushState({}, '', path);
    setCurrentPath(path);
  };

  if (!isAuthenticated) {
    return <Login onSuccess={() => navigate('/')} />;
  }

  return (
    <AppLayout currentPath={currentPath} onNavigate={navigate}>
      {currentPath === '/' && <Dashboard onNavigate={navigate} />}
      {currentPath === '/endpoints' && <Endpoints />}
      {currentPath === '/alerts' && <SiemAlerts onNavigate={navigate} />}
      {currentPath === '/incidents' && <Incidents />}
      {currentPath === '/soar' && <SoarPlaybooks />}
      {currentPath === '/forensics' && <Forensics />}
      {currentPath === '/copilot' && <AiCopilot />}
      {!['/', '/endpoints', '/alerts', '/incidents', '/soar', '/forensics', '/copilot'].includes(currentPath) && (
        <Dashboard onNavigate={navigate} />
      )}
    </AppLayout>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <ProtectedRouter />
    </AuthProvider>
  );
};
export default App;

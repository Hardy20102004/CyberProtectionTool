import React, { createContext, useContext, useState, useEffect } from 'react';
import { api } from '@/services/api';
import { AuthToken } from '@/types';

interface AuthContextType {
  isAuthenticated: boolean;
  role: string;
  email: string;
  mfaRequired: boolean;
  login: (email: string, pass: string, mfaCode?: string) => Promise<AuthToken>;
  logout: () => Promise<void>;
  hasRole: (allowedRoles: string[]) => boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    return !!localStorage.getItem('aegis_access_token');
  });
  const [role, setRole] = useState<string>(() => {
    return localStorage.getItem('aegis_user_role') || 'Analyst';
  });
  const [email, setEmail] = useState<string>(() => {
    return localStorage.getItem('aegis_user_email') || 'analyst@aegis-ai.gov';
  });
  const [mfaRequired, setMfaRequired] = useState<boolean>(false);

  useEffect(() => {
    const token = localStorage.getItem('aegis_access_token');
    if (token) {
      setIsAuthenticated(true);
    }
  }, []);

  const login = async (emailInput: string, passwordInput: string, mfaCode?: string): Promise<AuthToken> => {
    try {
      const res = await api.post<AuthToken>('/auth/login', {
        email: emailInput,
        password: passwordInput,
        mfa_code: mfaCode
      });

      if (res.data.mfa_required) {
        setMfaRequired(true);
        return res.data;
      }

      localStorage.setItem('aegis_access_token', res.data.access_token);
      localStorage.setItem('aegis_refresh_token', res.data.refresh_token);
      localStorage.setItem('aegis_user_role', res.data.role);
      localStorage.setItem('aegis_user_email', emailInput);

      setIsAuthenticated(true);
      setRole(res.data.role);
      setEmail(emailInput);
      setMfaRequired(false);

      return res.data;
    } catch (error) {
      throw error;
    }
  };

  const logout = async () => {
    try {
      if (isAuthenticated) {
        await api.post('/auth/logout');
      }
    } catch (e) {
      console.error('Logout error:', e);
    } finally {
      localStorage.removeItem('aegis_access_token');
      localStorage.removeItem('aegis_refresh_token');
      localStorage.removeItem('aegis_user_role');
      localStorage.removeItem('aegis_user_email');
      setIsAuthenticated(false);
      setRole('Analyst');
    }
  };

  const hasRole = (allowedRoles: string[]) => {
    if (role === 'SuperAdmin') return true;
    return allowedRoles.includes(role);
  };

  return (
    <AuthContext.Provider value={{ isAuthenticated, role, email, mfaRequired, login, logout, hasRole }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

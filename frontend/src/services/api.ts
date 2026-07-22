import axios from 'axios';
import { AuthToken } from '@/types';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';

export const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request Interceptor: Attach JWT Access Token from local storage
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('aegis_access_token');
    if (token && config.headers) {
      config.headers['Authorization'] = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response Interceptor: Handle JWT rotation/expiry & automatic logout on 401
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    if (error.response?.status === 401 && !originalRequest._retry) {
      originalRequest._retry = true;
      const refreshToken = localStorage.getItem('aegis_refresh_token');
      if (refreshToken) {
        try {
          const res = await axios.post<AuthToken>(`${API_BASE_URL}/auth/refresh?refresh_token=${refreshToken}`);
          localStorage.setItem('aegis_access_token', res.data.access_token);
          localStorage.setItem('aegis_refresh_token', res.data.refresh_token);
          if (originalRequest.headers) {
            originalRequest.headers['Authorization'] = `Bearer ${res.data.access_token}`;
          }
          return api(originalRequest);
        } catch (refreshErr) {
          localStorage.removeItem('aegis_access_token');
          localStorage.removeItem('aegis_refresh_token');
          localStorage.removeItem('aegis_user_role');
          window.location.href = '/login';
        }
      } else {
        localStorage.removeItem('aegis_access_token');
        localStorage.removeItem('aegis_refresh_token');
        localStorage.removeItem('aegis_user_role');
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

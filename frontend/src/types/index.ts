export interface User {
  id: string;
  email: string;
  full_name: string;
  role?: {
    name: string;
    permissions: Record<string, boolean>;
  };
  mfa_enabled: boolean;
  is_active: boolean;
}

export interface AuthToken {
  access_token: string;
  refresh_token: string;
  role: string;
  mfa_required?: boolean;
}

export interface Endpoint {
  id: string;
  hostname: string;
  os_type: 'Linux' | 'Windows' | 'macOS';
  os_version: string;
  ip_address: string;
  mac_address: string;
  agent_version: string;
  status: 'ONLINE' | 'OFFLINE' | 'ISOLATED' | 'COMPROMISED';
  isolation_status: 'NORMAL' | 'ISOLATED' | 'QUARANTINED';
  last_heartbeat: string;
  system_metadata?: Record<string, any>;
}

export interface Alert {
  id: string;
  created_at: string;
  endpoint_id: string;
  title: string;
  description: string;
  severity: 'Info' | 'Low' | 'Medium' | 'High' | 'Critical';
  ai_anomaly_score: number;
  mitre_technique_id?: string;
  mitre_tactic?: string;
  status: 'NEW' | 'INVESTIGATING' | 'CONTAINED' | 'FALSE_POSITIVE' | 'RESOLVED';
  evidence_data?: Record<string, any>;
}

export interface Incident {
  id: string;
  incident_code: string;
  title: string;
  description: string;
  status: 'ACTIVE' | 'INVESTIGATING' | 'CONTAINED' | 'CLOSED';
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  ai_root_cause_analysis?: Record<string, any>;
  associated_alert_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface SoarExecution {
  id: string;
  incident_id?: string;
  playbook_name: string;
  action_type: string;
  target_endpoint_id?: string;
  status: 'PENDING' | 'RUNNING' | 'SUCCESS' | 'FAILED';
  execution_logs: string[];
  started_at: string;
}

export interface ForensicArtifact {
  id: string;
  incident_id?: string;
  artifact_type: string;
  file_name: string;
  file_hash_sha256: string;
  file_hash_md5: string;
  yara_match_result: string;
  extracted_strings: string[];
  network_iocs?: Record<string, any>[];
  uploaded_at: string;
}

export interface DashboardStats {
  active_threats: number;
  active_incidents: number;
  mttr_average_minutes: number;
  endpoints_total: number;
  endpoints_online: number;
  endpoints_isolated: number;
  ai_anomaly_index: number;
  system_status: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  severity: string;
}

export interface MitreTactic {
  tactic: string;
  tactic_id: string;
  techniques: MitreTechnique[];
}

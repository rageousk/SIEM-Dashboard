import { getAuthHeaders } from './auth';

const SCORING_API = "http://localhost:5000";

async function fetchWithAuth(input: RequestInfo, init: RequestInit = {}) {
  const headers = {
    ...getAuthHeaders(),
    ...((init.headers as Record<string, string>) || {}),
  };
  return fetch(input, { ...init, headers });
}

export interface ScoredLog {
  failed_login_count_1min: number;
  bytes_out_sum_10min: number;
  connection_count_1min: number;
  travel_speed_mph: number;
  hour_of_day: number;
  is_weekend: boolean;
  privilege: string;
  dest_ip: string;
  label: string;
  threat_flags: number;
}

export interface ScoreResult {
  anomaly_prediction: number;
  anomaly_score: number;
  anomaly_score_raw: number;
  risk_score: number;
  priority_score: number;
  severity: string;
}

export interface IPInfo {
  ip: string;
  country?: string;
  country_code?: string;
  city?: string;
  location?: {
    city?: string;
    country?: string;
    latitude?: number;
    longitude?: number;
  };
  isp?: string;
  domain?: string;
  is_tor_node?: boolean;
  is_vpn?: boolean;
  is_proxy?: boolean;
  is_datacenter?: boolean;
  abuse_velocity?: string;
  total_reports?: number;
  num_distinct_users?: number;
  risk_score?: number;
  threat_type?: string | string[];
  last_reported?: string;
  status?: string;
  // Rich fields from ip_reputation_db.json
  description?: string;
  category?: string;
  is_internal?: boolean;
  last_seen?: string;
  mitre_attack?: {
    technique_id?: string;
    technique_name?: string;
    tactic?: string;
    reference_url?: string;
  } | null;
}

export interface Incident {
  _id?: string;
  incident_id?: string;
  incident_name?: string;
  timestamp?: string;
  source_ip: string;
  dest_ip: string;
  user: string;
  privilege: string;
  role?: string;
  failed_login_count_1min: number;
  bytes_out_sum_10min: number;
  connection_count_1min: number;
  travel_speed_mph: number;
  hour_of_day: number;
  is_weekend?: boolean;
  anomaly_score: number;
  anomaly_score_raw?: number;
  risk_score?: number;
  priority_score: number;
  label: string;
  flag_brute_force: number;
  flag_impossible_travel: number;
  flag_data_exfiltration: number;
  flag_port_scan: number;
  flag_after_hours: number;
  threat_flags: number;
  severity?: string;
  status?: 'new' | 'active' | 'resolved' | 'closed';
  assigned_to?: string;
  comment?: string;
  classification?: string;
  tags?: string[];
  resolution?: string;
  resolution_reason?: string;
  resolved_by?: string;
  resolved_at?: string;
  ip_country?: string;
  ip_city?: string;
  ip_location?: { city?: string; country?: string; latitude?: number; longitude?: number };
  ip_isp?: string;
  dest_ip_country?: string;
  dest_ip_city?: string;
  updated_at?: string;
}

export async function healthCheck(): Promise<{ status: string; model_loaded: boolean }> {
  const res = await fetch(`${SCORING_API}/health`, { headers: getAuthHeaders() });
  return res.json();
}

export async function scoreLog(log: ScoredLog): Promise<ScoreResult> {
  const res = await fetchWithAuth(`${SCORING_API}/api/score`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(log),
  });
  if (!res.ok) throw new Error("Score request failed");
  return res.json();
}

export async function scoreBatch(logs: ScoredLog[]): Promise<{ results: ScoreResult[] }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/score/batch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ logs }),
  });
  if (!res.ok) throw new Error("Batch score request failed");
  return res.json();
}

export async function lookupIP(ip: string): Promise<IPInfo | { error: string } | null> {
  try {
    const res = await fetchWithAuth(`${SCORING_API}/api/threat/${encodeURIComponent(ip)}`);
    if (!res.ok) {
      return null;
    }
    return await res.json();
  } catch {
    return null;
  }
}

export async function lookupIPFullInfo(ip: string): Promise<IPInfo | null> {
  try {
    const res = await fetch(`${SCORING_API}/api/ip-info/${encodeURIComponent(ip)}`);
    if (!res.ok) return null;
    const data = await res.json();
    // If backend returned an error object instead of IP data, treat as not found
    if (data && data.success === false) return null;
    return data as IPInfo;
  } catch {
    return null;
  }
}

export async function fetchIncidents(limit = 1000, skip = 0): Promise<Incident[]> {
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents?limit=${limit}&skip=${skip}`);
  if (!res.ok) throw new Error("Failed to fetch incidents");
  const response = await res.json();
  // Extract incidents array from response data
  return response.data?.incidents || response || [];
}

export async function fetchIncidentsCount(): Promise<{ count: number }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents/count`);
  if (!res.ok) throw new Error("Failed to fetch incidents count");
  return res.json();
}

export async function fetchThreatIntel(): Promise<IPInfo[]> {
  const res = await fetchWithAuth(`${SCORING_API}/api/threat-intel`);
  if (!res.ok) throw new Error("Failed to fetch threat intel");
  const response = await res.json();
  // Handle both array response and wrapped response
  return Array.isArray(response) ? response : (response.data || response || []);
}

export async function updateIncidentStatus(incidentId: string, status: string, assignedTo?: string): Promise<Incident | null> {
  const body: Record<string, string> = { status };
  if (assignedTo !== undefined) {
    body.assigned_to = assignedTo;
  }
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents/${incidentId}/status`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const error = await res.json();
    console.error('Status update error:', error);
    throw new Error(error.error || error.message || "Failed to update incident");
  }
  const json = await res.json();
  return json.data || null;
}

export async function updateIncidentAssignee(incidentId: string, assignedTo: string): Promise<Incident | null> {
  // Send only assigned_to — backend auto-promotes new→active when assigning
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents/${incidentId}/status`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ assigned_to: assignedTo }),
  });
  if (!res.ok) {
    const error = await res.json();
    throw new Error(error.error || error.message || "Failed to update assignee");
  }
  const json = await res.json();
  return json.data || null;
}

export async function sendChatMessage(
  message: string,
  incidentContext?: object
): Promise<{ success: boolean; message: string; error?: string }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message, incident_context: incidentContext }),
  });
  return res.json();
}

export async function blockIP(
  ip: string,
  blockedBy = 'Analyst',
  blockedReason = 'Blocked by analyst'
): Promise<{ success: boolean; message?: string; error?: string }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/threat/${encodeURIComponent(ip)}/block`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blocked_by: blockedBy, blocked_reason: blockedReason }),
  });
  return res.json();
}

export async function unblockIP(ip: string): Promise<{ success: boolean; message?: string; error?: string }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/threat/${encodeURIComponent(ip)}/unblock`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
  });
  return res.json();
}

export interface BlockedIPEntry {
  ip: string;
  blocked_by?: string;
  blocked_reason?: string;
  blocked_at?: string;
  country?: string;
  isp?: string;
  risk_score?: number;
}

export async function fetchBlockedIPs(): Promise<BlockedIPEntry[]> {
  const res = await fetchWithAuth(`${SCORING_API}/api/threat-intel`);
  if (!res.ok) return [];
  const data = await res.json();
  const all: IPInfo[] = Array.isArray(data) ? data : (data.data || []);
  return all
    .filter((e) => e.status === 'Blocked')
    .map((e) => ({
      ip: e.ip,
      blocked_by: (e as unknown as Record<string, string>).blocked_by,
      blocked_reason: (e as unknown as Record<string, string>).blocked_reason,
      blocked_at: (e as unknown as Record<string, string>).blocked_at,
      country: e.country || e.location?.country,
      isp: e.isp,
      risk_score: e.risk_score,
    }));
}

export interface ManageIncidentPayload {
  status: string;
  incident_name?: string;
  severity?: string;
  assigned_to?: string;
  tags?: string[];
  comment?: string;
  classification?: string;
  resolution?: string;
  resolved_by?: string;
}

export async function manageIncident(
  incidentId: string,
  payload: ManageIncidentPayload
): Promise<{ success: boolean; data?: Incident; message?: string; error?: string }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents/${incidentId}/close`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function simulateIncidents(): Promise<{ success: boolean; count?: number; message?: string; error?: string }> {
  const res = await fetchWithAuth(`${SCORING_API}/api/simulate-incidents`, { method: 'POST' });
  return res.json();
}

<<<<<<< HEAD
const SCORING_API = "http://localhost:5000";

=======
import { getAuthHeaders } from './auth';

const SCORING_API = "http://localhost:5000";

async function fetchWithAuth(input: RequestInfo, init: RequestInit = {}) {
  const headers = {
    ...getAuthHeaders(),
    ...((init.headers as Record<string, string>) || {}),
  };
  return fetch(input, { ...init, headers });
}

>>>>>>> 0129c40 (Added login page with google sign in functionality)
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
}

export interface Incident {
  _id?: string;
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
  ip_country?: string;
  ip_city?: string;
  ip_location?: { city?: string; country?: string; latitude?: number; longitude?: number };
  ip_isp?: string;
  dest_ip_country?: string;
  dest_ip_city?: string;
}

export async function healthCheck(): Promise<{ status: string; model_loaded: boolean }> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/health`);
=======
  const res = await fetch(`${SCORING_API}/health`, { headers: getAuthHeaders() });
>>>>>>> 0129c40 (Added login page with google sign in functionality)
  return res.json();
}

export async function scoreLog(log: ScoredLog): Promise<ScoreResult> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/api/score`, {
=======
  const res = await fetchWithAuth(`${SCORING_API}/api/score`, {
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(log),
  });
  if (!res.ok) throw new Error("Score request failed");
  return res.json();
}

export async function scoreBatch(logs: ScoredLog[]): Promise<{ results: ScoreResult[] }> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/api/score/batch`, {
=======
  const res = await fetchWithAuth(`${SCORING_API}/api/score/batch`, {
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ logs }),
  });
  if (!res.ok) throw new Error("Batch score request failed");
  return res.json();
}

export async function lookupIP(ip: string): Promise<IPInfo | { error: string } | null> {
  try {
<<<<<<< HEAD
    const res = await fetch(`${SCORING_API}/api/threat/${encodeURIComponent(ip)}`);
=======
    const res = await fetchWithAuth(`${SCORING_API}/api/threat/${encodeURIComponent(ip)}`);
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    if (!res.ok) {
      return null;
    }
    return await res.json();
  } catch {
    return null;
  }
}

export async function lookupIPFullInfo(ip: string): Promise<{
  ip: string;
  country?: string;
  city?: string;
  location?: { city?: string; country?: string; latitude?: number; longitude?: number };
  isp?: string;
  risk_score?: number;
  threat_type?: string;
  [key: string]: any;
} | null> {
  try {
<<<<<<< HEAD
    const res = await fetch(`${SCORING_API}/api/ip-info/${encodeURIComponent(ip)}`);
=======
    const res = await fetchWithAuth(`${SCORING_API}/api/ip-info/${encodeURIComponent(ip)}`);
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    if (!res.ok) {
      return null;
    }
    return await res.json();
  } catch {
    return null;
  }
}

export async function fetchIncidents(limit = 1000, skip = 0): Promise<Incident[]> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/api/incidents?limit=${limit}&skip=${skip}`);
=======
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents?limit=${limit}&skip=${skip}`);
>>>>>>> 0129c40 (Added login page with google sign in functionality)
  if (!res.ok) throw new Error("Failed to fetch incidents");
  const response = await res.json();
  // Extract incidents array from response data
  return response.data?.incidents || response || [];
}

export async function fetchIncidentsCount(): Promise<{ count: number }> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/api/incidents/count`);
=======
  const res = await fetchWithAuth(`${SCORING_API}/api/incidents/count`);
>>>>>>> 0129c40 (Added login page with google sign in functionality)
  if (!res.ok) throw new Error("Failed to fetch incidents count");
  return res.json();
}

export async function fetchThreatIntel(): Promise<IPInfo[]> {
<<<<<<< HEAD
  const res = await fetch(`${SCORING_API}/api/threat-intel`);
=======
  const res = await fetchWithAuth(`${SCORING_API}/api/threat-intel`);
>>>>>>> 0129c40 (Added login page with google sign in functionality)
  if (!res.ok) throw new Error("Failed to fetch threat intel");
  const response = await res.json();
  // Handle both array response and wrapped response
  return Array.isArray(response) ? response : (response.data || response || []);
}

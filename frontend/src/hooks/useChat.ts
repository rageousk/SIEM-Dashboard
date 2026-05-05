import { useState, useCallback, useRef } from 'react';
import { getAuthHeaders } from '../services/auth';
import { fetchIncidents, fetchBlockedIPs } from '../services/api';

const BACKEND_API = "http://localhost:5000";

// Characters revealed per tick — higher = faster
const STREAM_CHARS_PER_TICK = 4;
const STREAM_TICK_MS = 12;

export interface Attachment {
  name: string;
  type: string;
  size: number;
}

export interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  attachments?: Attachment[];
  timestamp: Date;
  isError?: boolean;
  isStreaming?: boolean;
  followUps?: string[];
}

async function buildDashboardContext() {
  try {
    const [incidents, blockedIPs] = await Promise.all([
      fetchIncidents(100000),
      fetchBlockedIPs(),
    ]);

    const now = Date.now();
    const h24 = now - 24 * 60 * 60 * 1000;
    const h1  = now - 60 * 60 * 1000;

    const total = incidents.length;
    const last24h = incidents.filter(i => i.timestamp && new Date(i.timestamp).getTime() >= h24);
    const last1h  = incidents.filter(i => i.timestamp && new Date(i.timestamp).getTime() >= h1);

    // Status breakdown
    const statusCounts: Record<string, number> = { new: 0, active: 0, resolved: 0, closed: 0 };
    incidents.forEach(i => { const s = i.status || 'new'; statusCounts[s] = (statusCounts[s] || 0) + 1; });

    // Severity breakdown
    const severityCounts: Record<string, number> = {};
    incidents.forEach(i => {
      const sev = i.severity || 'unknown';
      severityCounts[sev] = (severityCounts[sev] || 0) + 1;
    });

    // Attack type breakdown
    const attackCounts: Record<string, number> = {};
    incidents.forEach(i => { if (i.label) attackCounts[i.label] = (attackCounts[i.label] || 0) + 1; });

    // Resolved in last 24h
    const resolved24h = last24h.filter(i => i.status === 'resolved' || i.status === 'closed').length;
    const new24h      = last24h.filter(i => !i.status || i.status === 'new').length;
    const critical24h = last24h.filter(i => i.severity === 'critical').length;

    // Top source IPs in last 24h
    const ipCounts: Record<string, number> = {};
    last24h.forEach(i => { if (i.source_ip) ipCounts[i.source_ip] = (ipCounts[i.source_ip] || 0) + 1; });
    const topIPs = Object.entries(ipCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count }));

    // Hourly distribution (last 24h)
    const hourlyDist: Record<number, number> = {};
    last24h.forEach(i => {
      const h = i.hour_of_day ?? new Date(i.timestamp || '').getHours();
      hourlyDist[h] = (hourlyDist[h] || 0) + 1;
    });

    return {
      snapshot_time: new Date().toISOString(),
      total_incidents: total,
      last_24h_incidents: last24h.length,
      last_1h_incidents: last1h.length,
      resolved_last_24h: resolved24h,
      new_last_24h: new24h,
      critical_last_24h: critical24h,
      status_breakdown: statusCounts,
      severity_breakdown: severityCounts,
      attack_type_breakdown: attackCounts,
      blocked_ips_count: blockedIPs.length,
      top_source_ips_24h: topIPs,
      hourly_distribution_24h: hourlyDist,
    };
  } catch {
    return null;
  }
}

export function useChat() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  // Keep a ref in sync so the stable sendMessage callback always sees current messages
  const messagesRef = useRef<Message[]>(messages);

  const sendMessage = useCallback(async (text: string, files: File[]) => {
    if (!text.trim() && files.length === 0) return;

    const userMessage: Message = {
      id: crypto.randomUUID(),
      role: 'user',
      content: text,
      attachments: files.map((f) => ({ name: f.name, type: f.type, size: f.size })),
      timestamp: new Date(),
    };

    setMessages((prev) => {
      messagesRef.current = [...prev, userMessage];
      return messagesRef.current;
    });
    setIsLoading(true);

    try {
      // Fetch live dashboard context in parallel with the message send
      const dashboardContext = await buildDashboardContext();

      // Build conversation history from prior turns (before the message we just added)
      const priorMessages = messagesRef.current.slice(0, -1); // exclude the just-added user message
      const conversationHistory = priorMessages
        .filter(m => !m.isError && !m.isStreaming)
        .slice(-10)
        .map(m => ({ role: m.role, content: m.content }));

      const payload: Record<string, unknown> = { message: text };
      if (dashboardContext) payload.dashboard_context = dashboardContext;
      if (conversationHistory.length > 0) payload.conversation_history = conversationHistory;

      const response = await fetch(`${BACKEND_API}/api/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getAuthHeaders(),
        },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        const errorBody = await response.text();
        let errorMessage = response.statusText || 'Unknown error';
        try {
          const errorJson = JSON.parse(errorBody);
          errorMessage = errorJson.error || errorMessage;
        } catch {
          if (errorBody) errorMessage = errorBody;
        }
        throw new Error(errorMessage);
      }

      const data = await response.json();
      const fullContent = data.response ?? data.message ?? 'No response received from the server.';
      const followUps: string[] = Array.isArray(data.follow_up_suggestions) ? data.follow_up_suggestions : [];

      // ── Typing animation ──────────────────────────────────────────────────
      const streamId = crypto.randomUUID();
      setMessages(prev => [...prev, {
        id: streamId,
        role: 'assistant',
        content: '',
        timestamp: new Date(),
        isStreaming: true,
      }]);
      setIsLoading(false);

      let charsRevealed = 0;
      const interval = setInterval(() => {
        charsRevealed = Math.min(charsRevealed + STREAM_CHARS_PER_TICK, fullContent.length);
        const chunk = fullContent.slice(0, charsRevealed);
        const done = charsRevealed >= fullContent.length;
        setMessages(prev => prev.map(m =>
          m.id === streamId
            ? { ...m, content: chunk, isStreaming: !done, ...(done && followUps.length ? { followUps } : {}) }
            : m
        ));
        if (done) clearInterval(interval);
      }, STREAM_TICK_MS);
      // ─────────────────────────────────────────────────────────────────────

    } catch (err) {
      setIsLoading(false);
      setMessages(prev => [...prev, {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: err instanceof Error ? err.message : 'An unknown error occurred. Check backend connectivity.',
        timestamp: new Date(),
        isError: true,
      }]);
    }
  }, []);

  const clearMessages = useCallback(() => {
    setMessages([]);
  }, []);

  return { messages, isLoading, sendMessage, clearMessages };
}
import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { Sun, Moon, ShieldAlert, Activity, AlertTriangle, Globe, Users, Clock, BarChart2, Lock, LogOut } from 'lucide-react';
import { useChat } from '../hooks/useChat';
import { ArrowLeft } from 'lucide-react';
import { logoutUser } from '../services/auth';
import ChatMessage from '../components/ChatMessage';
import ChatInput from '../components/ChatInput';
import './AIChatPage.css';

interface Suggestion {
  icon: React.ReactNode;
  label: string;
  prompt: string;
}

const SUGGESTIONS: Suggestion[] = [
  { icon: <ShieldAlert size={15} />, label: 'Active threats', prompt: 'What are the active and new incidents right now? Summarize by severity and attack type.' },
  { icon: <Activity size={15} />, label: 'Last 24h summary', prompt: 'Give me a full summary of all security events from the last 24 hours including severity breakdown and top attack types.' },
  { icon: <AlertTriangle size={15} />, label: 'Critical incidents', prompt: 'List all critical severity incidents. Include the incident ID, attack type, source IP, and assigned analyst.' },
  { icon: <Users size={15} />, label: 'Analyst workload', prompt: 'Which analysts currently have the most active incidents assigned? Break down by analyst name.' },
  { icon: <Globe size={15} />, label: 'Top attacking IPs', prompt: 'What are the top source IP addresses generating incidents in the last 24 hours? Include their incident count and attack type.' },
  { icon: <BarChart2 size={15} />, label: 'Attack breakdown', prompt: 'Show me the breakdown of attack types detected across all incidents. Which is most common?' },
  { icon: <Clock size={15} />, label: 'Unresolved backlog', prompt: 'How many incidents are currently unresolved (status new or active)? Which are highest priority?' },
  { icon: <Lock size={15} />, label: 'Blocked IPs', prompt: 'How many IPs are currently blocked? Summarize the threat types and risk scores of the blocked IPs.' },
];

const AIChatPage: React.FC = () => {
  const navigate = useNavigate();
  const { messages, isLoading, sendMessage, clearMessages } = useChat();

  const [showSignOutConfirm, setShowSignOutConfirm] = useState(false);

  // Follow-up chips come directly from the last assistant message (set by the backend)
  const lastMsg = messages[messages.length - 1];
  const followUpChips = (!isLoading && lastMsg?.role === 'assistant' && !lastMsg.isStreaming && !lastMsg.isError)
    ? (lastMsg.followUps ?? [])
    : [];

  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    return (document.documentElement.getAttribute('data-theme') as 'light' | 'dark') || 'dark';
  });
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  }, [theme]);
  const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');

  const messagesEndRef = useRef<HTMLDivElement>(null);

  const handleLogout = useCallback(() => {
    setShowSignOutConfirm(true);
  }, []);

  const confirmSignOut = useCallback(() => {
    logoutUser();
    navigate('/login');
  }, [navigate]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  return (
    <div className="chat-page">
      <div className="gradient-canvas" aria-hidden="true">
        <div className="gradient-orb orb-1" />
        <div className="gradient-orb orb-2" />
        <div className="gradient-orb orb-3" />
        <div className="gradient-orb orb-4" />
        <div className="noise-overlay" />
      </div>

      <header className="chat-header">
        <div className="header-brand">
          <button className="back-btn" aria-label="Back to dashboard" onClick={() => navigate('/')}>
            <ArrowLeft size={18} />
          </button>
          <div className="brand-text">
            <span className="brand-name">AI<span className="brand-accent">·SIEM</span></span>
            <span className="brand-sub">Assistant</span>
          </div>
        </div>

        <div className="header-actions">
          {messages.length > 0 && (
            <button className="clear-session-btn" onClick={clearMessages}>
              Clear Session
            </button>
          )}

          <button className="chat-nav-btn" onClick={handleLogout}>
            Sign Out
          </button>
        </div>
      </header>

      <main className="chat-main">
        {messages.length === 0 ? (
          <div className="empty-state">
            <div className="empty-glyph">
              <ShieldAlert size={48} strokeWidth={1.25} color="var(--accent)" />
            </div>
            <h2 className="empty-title">AI Security Assistant</h2>
            <p className="empty-desc">Ask anything about your live incident data, threat intelligence, analyst workload, or attack patterns. All answers are grounded in your real dashboard data.</p>

            <div className="suggestions-grid">
              {SUGGESTIONS.map((s, i) => (
                <button
                  key={i}
                  className="suggestion-card"
                  onClick={() => sendMessage(s.prompt, [])}
                >
                  <span className="suggestion-icon">{s.icon}</span>
                  <span className="suggestion-label">{s.label}</span>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="messages-list">
            {messages.map((msg) => (
              <ChatMessage key={msg.id} message={msg} />
            ))}

            {/* Follow-up suggestion chips after the last AI response */}
            {!isLoading && followUpChips.length > 0 && (
              <div className="followup-chips">
                {followUpChips.map((chip, i) => (
                  <button
                    key={i}
                    className="followup-chip"
                    onClick={() => sendMessage(chip, [])}
                  >
                    {chip}
                  </button>
                ))}
              </div>
            )}

            {isLoading && (
              <div className="thinking-row">
                <div className="thinking-avatar">
                  <ShieldAlert size={15} />
                </div>
                <div className="thinking-bubble">
                  <span className="thinking-label">Analyzing data</span>
                  <div className="typing-dots">
                    <span /><span /><span />
                  </div>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>
        )}
      </main>

      <footer className="chat-footer">
        <ChatInput onSend={sendMessage} isLoading={isLoading} />
      </footer>

      {/* Sign-out confirm dialog */}
      {showSignOutConfirm && (
        <div className="signout-overlay" onClick={() => setShowSignOutConfirm(false)}>
          <div className="signout-dialog" onClick={e => e.stopPropagation()}>
            <div className="signout-dialog-icon">
              <LogOut size={26} />
            </div>
            <h3>Sign Out?</h3>
            <p>Are you sure you want to sign out of <strong>AI·SIEM</strong>?</p>
            <div className="signout-dialog-actions">
              <button className="signout-dialog-cancel" onClick={() => setShowSignOutConfirm(false)}>Cancel</button>
              <button className="signout-dialog-confirm" onClick={confirmSignOut}>Sign Out</button>
            </div>
          </div>
        </div>
      )}

      {/* Floating theme toggle — bottom right */}
      <button
        className="chat-theme-fab"
        onClick={toggleTheme}
        title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
      >
        {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
      </button>
    </div>
  );
};

export default AIChatPage;
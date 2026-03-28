import React, { useEffect, useRef } from 'react';
import { useChat } from '../hooks/useChat';
import ChatMessage from '../components/ChatMessage';
import ChatInput from '../components/ChatInput';
import './AIChatPage.css';

const SuggestionIcons: Record<string, React.ReactNode> = {
  anomalies: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
      <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
    </svg>
  ),
  threats: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>
    </svg>
  ),
  critical: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>
  ),
  ips: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/>
      <line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>
    </svg>
  ),
  logins: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>
    </svg>
  ),
  report: (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/>
      <line x1="6" y1="20" x2="6" y2="14"/>
    </svg>
  ),
};

const SUGGESTIONS = [
  { icon: '⚠', label: 'Analyze anomalies', prompt: 'Analyze recent network anomalies and summarize any suspicious patterns.' },
  { icon: '◷', label: 'Last 24h threats', prompt: 'Summarize all threat events from the last 24 hours by severity.' },
  { icon: '◈', label: 'Critical alerts', prompt: 'List all critical severity alerts currently active in the system.' },
  { icon: '⊞', label: 'Top source IPs', prompt: 'What are the top 10 source IP addresses generating the most events today?' },
  { icon: '≡', label: 'Failed logins', prompt: 'Show me accounts with the most failed login attempts in the past week.' },
  { icon: '🌏︎', label: 'Geographic reports', prompt: 'Give me a summary report of the various locations that users have logged in the past week.' },
];

const AIChatPage: React.FC = () => {
  const { messages, isLoading, sendMessage, clearMessages } = useChat();
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const mainRef = useRef<HTMLElement>(null);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  return (
    <div className="chat-page">
      {/* Animated gradient background */}
      <div className="gradient-canvas" aria-hidden="true">
        <div className="gradient-orb orb-1" />
        <div className="gradient-orb orb-2" />
        <div className="gradient-orb orb-3" />
        <div className="gradient-orb orb-4" />
        <div className="noise-overlay" />
      </div>

      {/* Header */}
      <header className="chat-header">
        <div className="header-brand">
          <div className="brand-mark">
            <svg width="28" height="28" viewBox="0 0 28 28" fill="none">
              <polygon points="14,2 26,8 26,20 14,26 2,20 2,8" stroke="#00d4ff" strokeWidth="1.5" fill="none" />
              <polygon points="14,7 21,11 21,18 14,22 7,18 7,11" stroke="#00d4ff" strokeWidth="1" fill="rgba(0,212,255,0.08)" />
              <circle cx="14" cy="14" r="2.5" fill="#00d4ff" />
            </svg>
          </div>
          <div className="brand-text">
            <span className="brand-name">SIEM<span className="brand-accent">·AI</span></span>
            <span className="brand-sub">Analytics Console</span>
          </div>
        </div>

        <div className="header-info" />

        <div className="header-actions">
          {messages.length > 0 && (
            <button className="clear-session-btn" onClick={clearMessages} title="Clear conversation history">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6l-1 14H6L5 6" />
                <path d="M10 11v6" />
                <path d="M14 11v6" />
              </svg>
              Clear Session
            </button>
          )}
        </div>
      </header>

      {/* Messages */}
      <main className="chat-main" ref={mainRef}>
        {messages.length === 0 ? (
          <div className="empty-state">
            <div className="empty-glyph" aria-hidden="true">
              <svg width="56" height="56" viewBox="0 0 56 56" fill="none">
                <polygon points="28,4 52,16 52,40 28,52 4,40 4,16" stroke="#00d4ff" strokeWidth="1.5" fill="none" strokeDasharray="4 2" />
                <polygon points="28,12 44,20 44,36 28,44 12,36 12,20" stroke="#00d4ff" strokeWidth="1" fill="rgba(0,212,255,0.05)" />
                <circle cx="28" cy="28" r="6" fill="none" stroke="#00d4ff" strokeWidth="1.5" />
                <line x1="28" y1="16" x2="28" y2="22" stroke="#00d4ff" strokeWidth="1" />
                <line x1="28" y1="34" x2="28" y2="40" stroke="#00d4ff" strokeWidth="1" />
                <line x1="16" y1="28" x2="22" y2="28" stroke="#00d4ff" strokeWidth="1" />
                <line x1="34" y1="28" x2="40" y2="28" stroke="#00d4ff" strokeWidth="1" />
              </svg>
            </div>
            <h2 className="empty-title">AI Assistant</h2>
            <p className="empty-desc">
              Hello!<br />
              Type a prompt to get started.
            </p>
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

            {isLoading && (
              <div className="msg-wrapper msg-assistant">
                <div className="msg-avatar">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <path d="M12 2L2 7l10 5 10-5-10-5z" />
                    <path d="M2 17l10 5 10-5" />
                    <path d="M2 12l10 5 10-5" />
                  </svg>
                </div>
                <div className="msg-content-col">
                  <div className="msg-meta">
                    <span className="msg-role-label">SIEM·AI</span>
                  </div>
                  <div className="msg-bubble">
                    <div className="typing-dots">
                      <span /><span /><span />
                    </div>
                  </div>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>
        )}
      </main>

      {/* Input */}
      <footer className="chat-footer">
        <ChatInput onSend={sendMessage} isLoading={isLoading} />
      </footer>
    </div>
  );
};

export default AIChatPage;
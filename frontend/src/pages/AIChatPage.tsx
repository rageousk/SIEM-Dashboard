<<<<<<< HEAD
import React, { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useChat } from '../hooks/useChat';
import { ArrowLeft } from 'lucide-react';
=======
import React, { useEffect, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useChat } from '../hooks/useChat';
import { ArrowLeft } from 'lucide-react';
import { logoutUser } from '../services/auth';
>>>>>>> 0129c40 (Added login page with google sign in functionality)
import ChatMessage from '../components/ChatMessage';
import ChatInput from '../components/ChatInput';
import './AIChatPage.css';

interface Suggestion {
  icon: string;
  label: string;
  prompt: string;
}

const SUGGESTIONS: Suggestion[] = [
  { icon: '⚠', label: 'Analyze anomalies', prompt: 'Analyze recent network anomalies and summarize any suspicious patterns.'},
  { icon: '◷', label: 'Last 24h threats', prompt: 'Summarize all threat events from the last 24 hours by severity.' },
  { icon: '◈', label: 'Critical alerts', prompt: 'List all critical severity alerts currently active in the system.' },
  { icon: '⊞', label: 'Top source IPs', prompt: 'What are the top 10 source IP addresses generating the most events today?' },
  { icon: '≡', label: 'Failed logins', prompt: 'Show me accounts with the most failed login attempts in the past week.' },
  { icon: '🌏︎', label: 'Geographic reports', prompt: 'Give me a summary report of the various locations that users have logged in the past week.' },
];

const AIChatPage: React.FC = () => {
  const navigate = useNavigate();
  const { messages, isLoading, sendMessage, clearMessages } = useChat();
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const mainRef = useRef<HTMLElement>(null);
<<<<<<< HEAD
=======
  const handleLogout = useCallback(() => {
    logoutUser();
    navigate('/login');
  }, [navigate]);
>>>>>>> 0129c40 (Added login page with google sign in functionality)

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  return (
    <div className="chat-page">
      {/* Gradient background */}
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
          <button className="back-btn" onClick={() => navigate('/')} title="Back to Dashboard">
            <ArrowLeft size={18} />
          </button>
          <div className="brand-mark">
            <svg width="28" height="28" viewBox="0 0 28 28" fill="none">
              <polygon points="14,2 26,8 26,20 14,26 2,20 2,8" stroke="#00d4ff" strokeWidth="1.5" fill="none" />
              <polygon points="14,7 21,11 21,18 14,22 7,18 7,11" stroke="#00d4ff" strokeWidth="1" fill="rgba(0,212,255,0.08)" />
              <circle cx="14" cy="14" r="2.5" fill="#00d4ff" />
            </svg>
          </div>
          <div className="brand-text">
            <span className="brand-name">AI<span className="brand-accent">·SIEM</span></span>
            <span className="brand-sub">Assistant</span>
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
<<<<<<< HEAD
=======
          <button className="chat-nav-btn" onClick={handleLogout} title="Sign out">
            Sign Out
          </button>
>>>>>>> 0129c40 (Added login page with google sign in functionality)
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
              Welcome to the conversation page!<br />
              Type a prompt to get an in-depth <br />
              analysis of network logs from our AI assistant.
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
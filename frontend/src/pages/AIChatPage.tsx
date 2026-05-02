import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { Sun, Moon } from 'lucide-react';
import { useChat } from '../hooks/useChat';
import { ArrowLeft } from 'lucide-react';
import { logoutUser } from '../services/auth';
import ChatMessage from '../components/ChatMessage';
import ChatInput from '../components/ChatInput';
import './AIChatPage.css';

interface Suggestion {
  icon: string;
  label: string;
  prompt: string;
}

const SUGGESTIONS: Suggestion[] = [
  { icon: '⚠', label: 'Analyze anomalies', prompt: 'Analyze recent network anomalies and summarize any suspicious patterns.' },
  { icon: '◷', label: 'Last 24h threats', prompt: 'Summarize all threat events from the last 24 hours by severity.' },
  { icon: '◈', label: 'Critical alerts', prompt: 'List all critical severity alerts currently active in the system.' },
  { icon: '⊞', label: 'Top source IPs', prompt: 'What are the top 10 source IP addresses generating the most events today?' },
  { icon: '≡', label: 'Failed logins', prompt: 'Show me accounts with the most failed login attempts in the past week.' },
  { icon: '🌏︎', label: 'Geographic reports', prompt: 'Give me a summary of login locations from the past week.' },
];

const AIChatPage: React.FC = () => {
  const navigate = useNavigate();
  const { messages, isLoading, sendMessage, clearMessages } = useChat();

  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    return (document.documentElement.getAttribute('data-theme') as 'light' | 'dark') || 'dark';
  });
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  }, [theme]);
  const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const mainRef = useRef<HTMLElement>(null);

  const handleLogout = useCallback(() => {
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

          <button className="theme-toggle-btn" onClick={toggleTheme} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}>
            {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
            <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
          </button>

          <button className="chat-nav-btn" onClick={handleLogout}>
            Sign Out
          </button>
        </div>
      </header>

      <main className="chat-main" ref={mainRef}>
        {messages.length === 0 ? (
          <div className="empty-state">
            <h2>AI Assistant</h2>

            <div className="suggestions-grid">
              {SUGGESTIONS.map((s, i) => (
                <button
                  key={i}
                  className="suggestion-card"
                  onClick={() => sendMessage(s.prompt, [])}
                >
                  <span>{s.icon}</span>
                  <span>{s.label}</span>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="messages-list">
            {messages.map((msg) => (
              <ChatMessage key={msg.id} message={msg} />
            ))}

            {isLoading && <div>Thinking...</div>}

            <div ref={messagesEndRef} />
          </div>
        )}
      </main>

      <footer className="chat-footer">
        <ChatInput onSend={sendMessage} isLoading={isLoading} />
      </footer>
    </div>
  );
};

export default AIChatPage;
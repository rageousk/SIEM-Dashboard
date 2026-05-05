import React, { useState, useEffect } from 'react';
import ReactMarkdown from 'react-markdown';
import type { Message } from '../hooks/useChat';

interface ChatMessageProps {
  message: Message;
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function getFileIcon(type: string): string {
  if (type.startsWith('image/')) return '🖼';
  if (type.includes('pdf')) return '📄';
  if (type.includes('json') || type.includes('xml') || type.includes('yaml')) return '⌥';
  if (type.includes('text') || type.includes('log') || type.includes('csv')) return '≡';
  return '⊞';
}

const ChatMessage: React.FC<ChatMessageProps> = ({ message }) => {
  const isUser = message.role === 'user';
  const timeStr = message.timestamp.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  });

  // Blinking cursor state — only active while streaming
  const [cursorVisible, setCursorVisible] = useState(true);
  useEffect(() => {
    if (!message.isStreaming) return;
    const t = setInterval(() => setCursorVisible(v => !v), 500);
    return () => clearInterval(t);
  }, [message.isStreaming]);

  return (
    <div className={`msg-wrapper ${isUser ? 'msg-user' : 'msg-assistant'}`}>
      <div className="msg-avatar" aria-hidden="true">
        {isUser ? (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
            <circle cx="12" cy="7" r="4" />
          </svg>
        ) : (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M12 2L2 7l10 5 10-5-10-5z" />
            <path d="M2 17l10 5 10-5" />
            <path d="M2 12l10 5 10-5" />
          </svg>
        )}
      </div>

      <div className="msg-content-col">
        <div className="msg-meta">
          <span className="msg-role-label">{isUser ? 'YOU' : 'AI ASSISTANT'}</span>
          <span className="msg-timestamp">{timeStr}</span>
        </div>

        <div className={`msg-bubble ${message.isError ? 'msg-bubble-error' : ''}`}>
          {(message.content || message.isStreaming) && (
            <div className="msg-text markdown-body">
              {isUser ? (
                message.content
              ) : (
                <>
                  <ReactMarkdown>{message.content}</ReactMarkdown>
                  {message.isStreaming && (
                    <span
                      className="typing-cursor"
                      style={{ opacity: cursorVisible ? 1 : 0, transition: 'opacity 0.1s' }}
                    >▋</span>
                  )}
                </>
              )}
            </div>
          )}

          {message.attachments && message.attachments.length > 0 && (
            <div className="msg-attachments">
              {message.attachments.map((att, i) => (
                <div key={i} className="att-chip">
                  <span className="att-icon">{getFileIcon(att.type)}</span>
                  <span className="att-name">{att.name}</span>
                  <span className="att-size">{formatFileSize(att.size)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ChatMessage;
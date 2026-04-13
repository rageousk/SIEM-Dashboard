import { useState, useCallback } from 'react';

const BACKEND_API = "http://localhost:5000";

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
}

export function useChat() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [isLoading, setIsLoading] = useState(false);

  const sendMessage = useCallback(async (text: string, files: File[]) => {
    if (!text.trim() && files.length === 0) return;

    const userMessage: Message = {
      id: crypto.randomUUID(),
      role: 'user',
      content: text,
      attachments: files.map((f) => ({ name: f.name, type: f.type, size: f.size })),
      timestamp: new Date(),
    };

    setMessages((prev) => [...prev, userMessage]);
    setIsLoading(true);

    try {
      // Send JSON payload to backend
      const payload = { message: text };

      const response = await fetch(`${BACKEND_API}/api/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        const errorBody = await response.text();
        let errorMessage = response.statusText || 'Unknown error';
        // Extract the error key from the JSON response so the message can render it
        try {
          const errorJson = JSON.parse(errorBody);
          errorMessage = errorJson.error || errorMessage;
        } catch {
          // If not JSON, use raw text if available
          if (errorBody) {
            errorMessage = errorBody;
          }
        }
        throw new Error(errorMessage);
      }

      const data = await response.json();

      const assistantMessage: Message = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: data.response ?? data.message ?? 'No response received from the server.',
        timestamp: new Date(),
      };

      setMessages((prev) => [...prev, assistantMessage]);
    } catch (err) {

      const errorMessage: Message = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content:
          err instanceof Error ? err.message : 'An unknown error occurred. Check backend connectivity.',
        timestamp: new Date(),
        isError: true,
      };
      setMessages((prev) => [...prev, errorMessage]);
    } finally {
      setIsLoading(false);
    }
  }, []);

  const clearMessages = useCallback(() => {
    setMessages([]);
  }, []);

  return { messages, isLoading, sendMessage, clearMessages };
}
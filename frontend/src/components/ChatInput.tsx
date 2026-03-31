import React, { useState, useRef, useCallback } from "react";
import type { KeyboardEvent, ChangeEvent, DragEvent } from "react";

interface ChatInputProps {
  onSend: (text: string, files: File[]) => void;
  isLoading: boolean;
}

function getFileIcon(type: string): string {
  if (type.startsWith("image/")) return "🖼";
  if (type.includes("pdf")) return "📄";
  if (type.includes("json") || type.includes("xml") || type.includes("yaml"))
    return "⌥";
  if (type.includes("text") || type.includes("log") || type.includes("csv"))
    return "≡";
  return "⊞";
}

const ChatInput: React.FC<ChatInputProps> = ({ onSend, isLoading }) => {
  const [text, setText] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const addFiles = (newFiles: FileList | null) => {
    if (!newFiles) return;
    setFiles((prev) => [...prev, ...Array.from(newFiles)]);
  };

  const handleSend = useCallback(() => {
    if (isLoading || (!text.trim() && files.length === 0)) return;
    onSend(text, files);
    setText("");
    setFiles([]);
    if (textareaRef.current) {
      textareaRef.current.style.height = "auto";
    }
  }, [text, files, isLoading, onSend]);

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleTextChange = (e: ChangeEvent<HTMLTextAreaElement>) => {
    setText(e.target.value);
    const ta = e.target;
    ta.style.height = "auto";
    ta.style.height = `${Math.min(ta.scrollHeight, 220)}px`;
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    addFiles(e.target.files);
    e.target.value = "";
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => setIsDragging(false);

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    addFiles(e.dataTransfer.files);
  };

  const removeFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const canSend = !isLoading && (text.trim().length > 0 || files.length > 0);

  return (
    <div
      className={`input-shell ${isDragging ? "input-shell-drag" : ""}`}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      {isDragging && (
        <div className="drop-overlay">
          <span>Drop files to attach</span>
        </div>
      )}

      {files.length > 0 && (
        <div className="staged-files">
          {files.map((file, i) => (
            <div key={i} className="staged-chip">
              <span className="staged-icon">{getFileIcon(file.type)}</span>
              <span className="staged-name">{file.name}</span>
              <button
                className="staged-remove"
                onClick={() => removeFile(i)}
                title={`Remove ${file.name}`}
                aria-label={`Remove ${file.name}`}
              >
                ✕
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="input-row">
        <button
          className="ctrl-btn attach-ctrl"
          onClick={() => fileInputRef.current?.click()}
          disabled={isLoading}
          title="Attach files (or drag & drop)"
          aria-label="Attach files"
          style={{ fontSize: "1rem" }}
        >
          📎
        </button>

        <textarea
          ref={textareaRef}
          className="chat-textarea"
          value={text}
          onChange={handleTextChange}
          onKeyDown={handleKeyDown}
          placeholder="Query SIEM data · Analyze logs · Ask about threats..."
          rows={1}
          disabled={isLoading}
          aria-label="Message input"
        />

        <button
          className={`ctrl-btn send-ctrl ${canSend ? "send-ctrl-ready" : ""}`}
          onClick={handleSend}
          disabled={!canSend}
          title="Send message (Enter)"
          aria-label="Send message"
        >
          {isLoading ? (
            <span className="btn-spinner" aria-label="Sending..." />
          ) : (
            /* Upload Arrow SVG */
            <svg
              width="19"
              height="19"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="m12 19V5" />
              <path d="m5 12 7-7 7 7" />
            </svg>
          )}
        </button>

        <input
          ref={fileInputRef}
          type="file"
          multiple
          accept="image/*,.txt,.log,.json,.csv,.pdf,.xml,.yaml,.yml,.pcap"
          style={{ display: "none" }}
          onChange={handleFileChange}
          aria-hidden="true"
        />
      </div>

      <p className="input-hint-bar">
        <span>↵ Send</span>
        <span>⇧↵ New line</span>
        <span>Drag &amp; drop files</span>
      </p>
    </div>
  );
};

export default ChatInput;

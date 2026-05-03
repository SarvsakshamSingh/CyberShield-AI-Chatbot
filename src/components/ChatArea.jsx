/**
 * CyberShield AI — ChatArea Component
 * Manages messages, input, quick prompts, API calls, and typing indicator.
 * Calls POST /api/chat with conversation history.
 */

import { useState, useRef, useEffect, useCallback } from "react";
import MessageBubble from "./MessageBubble";
import { sendChatMessage } from "../services/api";

const QUICK_PROMPTS = [
  { label: "🚨 Account Hacked",    text: "My account got hacked — what do I do immediately?" },
  { label: "⚠️ Clicked Bad Link",  text: "I accidentally clicked a suspicious link in an email." },
  { label: "🔐 Enable 2FA",        text: "How do I set up two-factor authentication?" },
  { label: "❓ What is Phishing",  text: "What is phishing and how do I recognize it?" },
  { label: "🦠 Detect Malware",    text: "How do I detect malware on my Windows PC?" },
  { label: "🔒 Ransomware Help",   text: "My files are encrypted and I see a ransom note. What now?" },
];

const WELCOME_MESSAGE = {
  id:   "welcome",
  role: "ai",
  text: `Welcome to **CyberShield AI** — your advanced cybersecurity intelligence assistant.

I can help you with:
→ Threat detection & classification (phishing, malware, social engineering)
→ Incident response & step-by-step recovery
→ URL & password security analysis
→ Security hardening & best practices
→ Real-world attack scenario guidance

**Try one of the quick prompts below, or describe your situation.**`,
  threatClass: "safe",
  timestamp:   new Date(),
};

export default function ChatArea({ mode, sessionId, onThreatDetected, onNewMessage }) {
  const [messages, setMessages]   = useState([WELCOME_MESSAGE]);
  const [input, setInput]         = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const messagesEndRef             = useRef(null);
  const inputRef                   = useRef(null);

  // Auto-scroll to latest message
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isLoading]);

  // Build history in OpenAI format (last 8 turns)
  const buildHistory = useCallback(() => {
    return messages
      .filter(m => m.id !== "welcome")
      .slice(-8)
      .map(m => ({ role: m.role === "ai" ? "assistant" : "user", content: m.text }));
  }, [messages]);

  const sendMessage = useCallback(async (text) => {
    const userText = (text || input).trim();
    if (!userText || isLoading) return;

    setInput("");
    setIsLoading(true);

    // Add user message immediately
    const userMsg = {
      id:        crypto.randomUUID(),
      role:      "user",
      text:      userText,
      timestamp: new Date(),
    };
    setMessages(prev => [...prev, userMsg]);
    onNewMessage(userText);

    try {
      const data = await sendChatMessage({
        message:    userText,
        history:    buildHistory(),
        mode,
        session_id: sessionId,
      });

      const aiMsg = {
        id:          crypto.randomUUID(),
        role:        "ai",
        text:        data.reply,
        threatClass: data.threat_class,
        confidence:  data.confidence,
        timestamp:   new Date(data.timestamp),
      };
      setMessages(prev => [...prev, aiMsg]);
      onThreatDetected(data.threat_class);

    } catch (err) {
      setMessages(prev => [...prev, {
        id:          crypto.randomUUID(),
        role:        "ai",
        text:        `⚠️ Connection error: ${err.message}\n\nPlease check your API configuration and try again.`,
        threatClass: "safe",
        timestamp:   new Date(),
      }]);
    } finally {
      setIsLoading(false);
      inputRef.current?.focus();
    }
  }, [input, isLoading, mode, sessionId, buildHistory, onThreatDetected, onNewMessage]);

  const handleKeyDown = (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  return (
    <div className="chat-area">
      {/* Messages */}
      <div className="messages-container">
        {messages.map(msg => (
          <MessageBubble key={msg.id} message={msg} />
        ))}

        {/* Typing indicator */}
        {isLoading && (
          <div className="msg ai">
            <div className="avatar ai-avatar">🛡</div>
            <div className="bubble ai-bubble typing-bubble">
              <span className="typing-dot" />
              <span className="typing-dot" />
              <span className="typing-dot" />
              <span className="typing-label">Analyzing threat vectors…</span>
            </div>
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      {/* Quick Prompts */}
      <div className="quick-prompts">
        {QUICK_PROMPTS.map((qp) => (
          <button
            key={qp.label}
            className="quick-btn"
            onClick={() => sendMessage(qp.text)}
            disabled={isLoading}
          >
            {qp.label}
          </button>
        ))}
      </div>

      {/* Input Area */}
      <div className="input-area">
        <textarea
          ref={inputRef}
          className="chat-input"
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Describe your security concern, paste suspicious content, or ask anything…"
          rows={2}
          disabled={isLoading}
        />
        <button
          className="send-btn"
          onClick={() => sendMessage()}
          disabled={isLoading || !input.trim()}
        >
          SEND ▶
        </button>
      </div>
    </div>
  );
}

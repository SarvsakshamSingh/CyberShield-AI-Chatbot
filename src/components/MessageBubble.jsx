/**
 * CyberShield AI — MessageBubble Component
 * Renders individual chat messages with:
 * - Role-based styling (user vs AI)
 * - Threat classification badges
 * - Markdown-lite formatting (bold, step lists, code blocks)
 * - Timestamp display
 */

const THREAT_META = {
  safe:               { label: "✅ SAFE",           css: "badge-safe"     },
  phishing:           { label: "🎣 PHISHING",        css: "badge-phishing" },
  malware:            { label: "🦠 MALWARE",         css: "badge-malware"  },
  social_engineering: { label: "🎭 SOCIAL ENG.",     css: "badge-social"   },
};

/** Convert markdown-lite text to HTML string */
function renderText(text) {
  // Bold: **text**
  let html = text.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");

  // Split into lines for list detection
  const lines = html.split("\n");
  const parts = [];
  let inList = false;

  for (const line of lines) {
    const trimmed = line.trim();
    const isListItem = /^(\d+\.|[→•\-])/.test(trimmed);

    if (isListItem) {
      if (!inList) { parts.push("<ul class='step-list'>"); inList = true; }
      parts.push(`<li>${trimmed.replace(/^(\d+\.|[→•\-])\s*/, "")}</li>`);
    } else {
      if (inList) { parts.push("</ul>"); inList = false; }
      if (trimmed) parts.push(`<p>${trimmed}</p>`);
    }
  }
  if (inList) parts.push("</ul>");

  // Code blocks: `code`
  return parts.join("").replace(/`([^`]+)`/g, "<code>$1</code>");
}

function formatTime(date) {
  if (!date) return "";
  return new Date(date).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export default function MessageBubble({ message }) {
  const isAI    = message.role === "ai";
  const meta    = THREAT_META[message.threatClass] ?? THREAT_META.safe;
  const showBadge = isAI && message.id !== "welcome";

  return (
    <div className={`msg ${isAI ? "ai" : "user"}`}>
      {/* Avatar */}
      {isAI && <div className="avatar ai-avatar">🛡</div>}

      {/* Bubble */}
      <div className={`bubble ${isAI ? "ai-bubble" : "user-bubble"}`}>
        {/* Threat badge (AI messages only, not welcome) */}
        {showBadge && (
          <span className={`threat-badge ${meta.css}`}>{meta.label}</span>
        )}

        {/* Message content */}
        <div
          className="bubble-text"
          dangerouslySetInnerHTML={{ __html: renderText(message.text) }}
        />

        {/* Timestamp */}
        <span className="msg-time">{formatTime(message.timestamp)}</span>
      </div>

      {/* User avatar (right side) */}
      {!isAI && <div className="avatar user-avatar">👤</div>}
    </div>
  );
}

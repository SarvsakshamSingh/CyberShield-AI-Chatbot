/**
 * CyberShield AI — Sidebar Component
 * Tool buttons, threat radar stats, and conversation history list.
 */

const THREAT_COLORS = {
  phishing:           "#ff4757",
  malware:            "#ff4757",
  social_engineering: "#ffd166",
  safe:               "#00c97c",
};

export default function Sidebar({ threatStats, history, activePanel, onTogglePanel }) {
  return (
    <aside className="sidebar">
      {/* ── Tool Launchers ── */}
      <section className="sidebar-section">
        <h2 className="sidebar-title">⚡ TOOLS</h2>
        <button
          className={`tool-btn ${activePanel === "url" ? "active" : ""}`}
          onClick={() => onTogglePanel("url")}
        >
          🔗 URL Scanner
        </button>
        <button
          className={`tool-btn ${activePanel === "password" ? "active" : ""}`}
          onClick={() => onTogglePanel("password")}
        >
          🔐 Password Intel
        </button>
      </section>

      {/* ── Threat Radar ── */}
      <section className="sidebar-section">
        <h2 className="sidebar-title">📡 THREAT RADAR</h2>
        <div className="threat-radar">
          {Object.entries(threatStats).map(([cls, count]) => (
            <div key={cls} className="radar-row">
              <span className="radar-label">
                {cls.replace("_", " ")}
              </span>
              <span
                className="radar-count"
                style={{ color: THREAT_COLORS[cls] ?? "#8892a4" }}
              >
                {count}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* ── Chat History ── */}
      <section className="sidebar-section sidebar-history">
        <h2 className="sidebar-title">📁 HISTORY</h2>
        <div className="history-list">
          {history.length === 0 ? (
            <p className="history-empty">No messages yet…</p>
          ) : (
            history.map((item, i) => (
              <div key={i} className="history-item" title={item}>
                📝 {item}
              </div>
            ))
          )}
        </div>
      </section>
    </aside>
  );
}

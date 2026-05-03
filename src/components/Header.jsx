/**
 * CyberShield AI — Header Component
 * Logo, title, mode toggle (Beginner / Expert), online status indicator
 */

export default function Header({ mode, onModeChange }) {
  return (
    <header className="header">
      <div className="header-logo">
        <span className="logo-icon">🛡</span>
        <div>
          <h1 className="logo-title">CyberShield AI</h1>
          <p className="logo-sub">THREAT INTELLIGENCE ASSISTANT // v2.4.1</p>
        </div>
      </div>

      <div className="header-actions">
        {/* Beginner / Expert mode toggle */}
        <div className="mode-toggle" role="group" aria-label="Response mode">
          {["beginner", "expert"].map((m) => (
            <button
              key={m}
              className={`mode-btn ${mode === m ? "active" : ""}`}
              onClick={() => onModeChange(m)}
              aria-pressed={mode === m}
            >
              {m.toUpperCase()}
            </button>
          ))}
        </div>

        {/* Live status dot */}
        <div className="status-dot" title="System Online" />
      </div>
    </header>
  );
}

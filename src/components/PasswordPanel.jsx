/**
 * CyberShield AI — Password Panel Component
 * Live password analysis with strength meter, entropy, crack time.
 * Calls POST /api/check-password on every keystroke (debounced).
 */

import { useState, useEffect, useRef } from "react";
import { checkPassword } from "../services/api";

const STRENGTH_COLORS = {
  very_weak:   "#ff4757",
  weak:        "#ff6b35",
  fair:        "#ffd166",
  strong:      "#00ccff",
  very_strong: "#00c97c",
};

const STRENGTH_LABELS = {
  very_weak:   "VERY WEAK",
  weak:        "WEAK",
  fair:        "FAIR",
  strong:      "STRONG",
  very_strong: "VERY STRONG ✅",
};

const COMP_CHECKS = [
  { key: "has_uppercase", label: "A–Z" },
  { key: "has_lowercase", label: "a–z" },
  { key: "has_digits",    label: "0–9" },
  { key: "has_special",   label: "!@#" },
];

export default function PasswordPanel() {
  const [password, setPassword] = useState("");
  const [visible, setVisible]   = useState(false);
  const [result, setResult]     = useState(null);
  const debounceRef              = useRef(null);

  // Debounced analysis — fires 400ms after user stops typing
  useEffect(() => {
    if (!password) { setResult(null); return; }
    clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(async () => {
      try {
        const data = await checkPassword(password);
        setResult(data);
      } catch (_) {}
    }, 400);
    return () => clearTimeout(debounceRef.current);
  }, [password]);

  const strengthColor = result ? (STRENGTH_COLORS[result.strength] ?? "#8892a4") : "#333";
  const strengthPct   = result ? result.score : 0;

  return (
    <div className="tool-panel">
      <div className="tool-panel-title">🔐 PASSWORD INTELLIGENCE ANALYZER</div>

      {/* Input row */}
      <div className="tool-input-row">
        <input
          type={visible ? "text" : "password"}
          className="tool-input"
          value={password}
          onChange={e => setPassword(e.target.value)}
          placeholder="Type or paste a password to analyze…"
          autoComplete="off"
        />
        <button className="analyze-btn" onClick={() => setVisible(v => !v)}>
          {visible ? "HIDE" : "SHOW"}
        </button>
      </div>

      {/* Strength meter bar */}
      <div className="score-bar" style={{ marginTop: 10 }}>
        <div
          className="score-fill"
          style={{
            width:      `${strengthPct}%`,
            background: strengthColor,
            transition: "width 0.4s ease, background 0.4s ease",
          }}
        />
      </div>

      {result && (
        <div className="result-card">
          {/* Strength label */}
          <div className="result-score-row">
            <span className="result-label">Strength</span>
            <span className="result-score" style={{ color: strengthColor }}>
              {STRENGTH_LABELS[result.strength]} ({result.score}/100)
            </span>
          </div>

          {/* Character composition pills */}
          <div className="comp-row">
            {COMP_CHECKS.map(({ key, label }) => (
              <span
                key={key}
                className="comp-pill"
                style={{
                  background: result.composition[key] ? "rgba(0,201,124,0.15)" : "rgba(255,71,87,0.1)",
                  color:      result.composition[key] ? "#00c97c" : "#ff4757",
                  border:     `1px solid ${result.composition[key] ? "rgba(0,201,124,0.3)" : "rgba(255,71,87,0.3)"}`,
                }}
              >
                {result.composition[key] ? "✓" : "✗"} {label}
              </span>
            ))}
          </div>

          {/* Stats */}
          <div className="result-rows">
            <ResultRow label="Length"
              value={`${result.length} characters`}
              valueClass={result.length >= 12 ? "good" : "bad"} />
            <ResultRow label="Entropy"
              value={`${result.entropy_bits} bits`} />
            <ResultRow label="Est. Crack Time"
              value={result.crack_time}
              valueClass={result.score >= 65 ? "good" : "bad"} />
            <ResultRow label="Unique Characters"
              value={`${result.composition.unique_chars}`} />
            {result.is_common && (
              <ResultRow label="Breach Status"
                value="⚠️ Found in common password lists"
                valueClass="bad" />
            )}
          </div>

          {/* Improvement tips */}
          {result.improvements.length > 0 && (
            <div className="suggestions-section">
              <p className="flags-title">💡 Improvements</p>
              {result.improvements.map((tip, i) => (
                <div key={i} className="suggestion-item">→ {tip}</div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ResultRow({ label, value, valueClass }) {
  return (
    <div className="result-row">
      <span className="result-label">{label}</span>
      <span className={`result-val ${valueClass ?? ""}`}>{value}</span>
    </div>
  );
}

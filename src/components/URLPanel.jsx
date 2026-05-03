/**
 * CyberShield AI — URL Panel Component
 * Calls POST /api/check-url and renders risk score, flags, suggestions.
 */

import { useState } from "react";
import { checkURL } from "../services/api";

const RISK_COLORS = {
  low:      "#00c97c",
  medium:   "#ffd166",
  high:     "#ff6b35",
  critical: "#ff4757",
};

const SEV_COLORS = {
  low:      "#00c97c",
  medium:   "#ffd166",
  high:     "#ff6b35",
  critical: "#ff4757",
};

export default function URLPanel() {
  const [url, setUrl]         = useState("");
  const [result, setResult]   = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState(null);

  const analyze = async () => {
    if (!url.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await checkURL(url.trim());
      setResult(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const riskColor = result ? (RISK_COLORS[result.risk_level] ?? "#8892a4") : "#8892a4";

  return (
    <div className="tool-panel">
      <div className="tool-panel-title">🔗 URL SAFETY SCANNER</div>

      <div className="tool-input-row">
        <input
          type="text"
          className="tool-input"
          value={url}
          onChange={e => setUrl(e.target.value)}
          onKeyDown={e => e.key === "Enter" && analyze()}
          placeholder="https://example.com/verify-account?token=..."
        />
        <button className="analyze-btn" onClick={analyze} disabled={loading}>
          {loading ? "SCANNING…" : "SCAN"}
        </button>
      </div>

      {error && <p className="tool-error">❌ {error}</p>}

      {result && (
        <div className="result-card">
          {/* Risk score header */}
          <div className="result-score-row">
            <span className="result-label">Risk Score</span>
            <span className="result-score" style={{ color: riskColor }}>
              {result.risk_score}/100 — {result.risk_level.toUpperCase()}
            </span>
          </div>

          {/* Score bar */}
          <div className="score-bar">
            <div
              className="score-fill"
              style={{ width: `${result.risk_score}%`, background: riskColor }}
            />
          </div>

          {/* Meta rows */}
          <div className="result-rows">
            <ResultRow label="Protocol"
              value={result.is_https ? "✅ HTTPS Encrypted" : "❌ HTTP (Unencrypted)"}
              valueClass={result.is_https ? "good" : "bad"} />
            <ResultRow label="Domain" value={result.domain} />
          </div>

          {/* Flags */}
          {result.flags.length > 0 && (
            <div className="flags-section">
              <p className="flags-title">⚠️ Risk Flags</p>
              {result.flags.map((f, i) => (
                <div key={i} className="flag-item">
                  <span className="flag-sev" style={{ color: SEV_COLORS[f.severity] }}>
                    [{f.severity.toUpperCase()}]
                  </span>{" "}
                  {f.description}
                </div>
              ))}
            </div>
          )}

          {/* Suggestions */}
          {result.suggestions.length > 0 && (
            <div className="suggestions-section">
              <p className="flags-title">💡 Recommendations</p>
              {result.suggestions.map((s, i) => (
                <div key={i} className="suggestion-item">→ {s}</div>
              ))}
            </div>
          )}

          {/* VirusTotal */}
          {result.virustotal && (
            <div className="vt-section">
              <span className="vt-label">
                🔬 VirusTotal ({result.virustotal.source}):
              </span>{" "}
              <span className={result.virustotal.positives > 0 ? "bad" : "good"}>
                {result.virustotal.positives}/{result.virustotal.total} engines flagged
              </span>
              {result.virustotal.note && (
                <p className="vt-note">{result.virustotal.note}</p>
              )}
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

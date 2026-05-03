/**
 * CyberShield AI — Main App Component
 * Root layout: Header + Sidebar + ChatArea
 * Manages global state: mode, session, threat stats, active panel
 */

import { useState, useCallback } from "react";
import Header from "./components/Header";
import Sidebar from "./components/Sidebar";
import ChatArea from "./components/ChatArea";
import URLPanel from "./components/URLPanel";
import PasswordPanel from "./components/PasswordPanel";
import { v4 as uuidv4 } from "uuid";

export default function App() {
  const [mode, setMode] = useState("beginner");     // "beginner" | "expert"
  const [sessionId]     = useState(uuidv4);
  const [activePanel, setActivePanel] = useState(null); // "url" | "password" | null
  const [threatStats, setThreatStats] = useState({
    phishing: 0, malware: 0, social_engineering: 0, safe: 0,
  });
  const [history, setHistory] = useState([]); // sidebar history items

  const handleThreatDetected = useCallback((threatClass) => {
    setThreatStats(prev => ({
      ...prev,
      [threatClass]: (prev[threatClass] ?? 0) + 1,
    }));
  }, []);

  const addHistoryItem = useCallback((text) => {
    setHistory(prev => [text.slice(0, 40), ...prev].slice(0, 12));
  }, []);

  const togglePanel = (panel) =>
    setActivePanel(p => (p === panel ? null : panel));

  return (
    <div className="app-root">
      <Header
        mode={mode}
        onModeChange={setMode}
      />
      <div className="main-layout">
        <Sidebar
          threatStats={threatStats}
          history={history}
          activePanel={activePanel}
          onTogglePanel={togglePanel}
        />
        <div className="chat-column">
          {activePanel === "url"      && <URLPanel />}
          {activePanel === "password" && <PasswordPanel />}
          <ChatArea
            mode={mode}
            sessionId={sessionId}
            onThreatDetected={handleThreatDetected}
            onNewMessage={addHistoryItem}
          />
        </div>
      </div>
    </div>
  );
}

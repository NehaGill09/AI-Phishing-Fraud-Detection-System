import { useMemo, useState } from "react";
import { Activity, AlertTriangle, ArrowUpRight, CheckCircle2, Clock3, FileText, Link2, Mail, Radar, Shield, ShieldAlert, ShieldCheck, Sparkles, UploadCloud } from "lucide-react";

type ScanType = "url" | "email" | "message";
type Finding = { signal: string; evidence: string; points: number };
type Analysis = { scan_type: ScanType; risk_score: number; severity: string; summary: string; findings: Finding[]; url_count: number; disclaimer: string };
type HistoryItem = { id: number; label: string; severity: string; score: number; time: string };

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";
const samples: Record<ScanType, string> = {
  url: "https://secure-account-verify.example.com/login?continue=account",
  email: "Urgent action required: your account suspended. Verify your account and provide your password at https://bit.ly/account-check",
  message: "Congratulations winner! Claim your prize now. Send your one-time password to confirm your reward.",
};

function App() {
  const [scanType, setScanType] = useState<ScanType>("url");
  const [content, setContent] = useState("");
  const [result, setResult] = useState<Analysis | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [activeNav, setActiveNav] = useState("Overview");

  const stats = useMemo(() => ({
    total: history.length,
    flagged: history.filter((item) => item.score >= 20).length,
    avg: history.length ? Math.round(history.reduce((sum, item) => sum + item.score, 0) / history.length) : 0,
  }), [history]);

  async function runScan() {
    if (content.trim().length < 5) {
      setError("Enter at least 5 characters to analyze.");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API_URL}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: content.trim(), scan_type: scanType }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.detail || "The analysis service returned an error.");
      }
      const data: Analysis = await response.json();
      setResult(data);
      setHistory((items) => [{
        id: Date.now(), label: content.trim().slice(0, 54), severity: data.severity,
        score: data.risk_score, time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      }, ...items].slice(0, 8));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to connect to the API. Is the backend running?");
    } finally {
      setLoading(false);
    }
  }

  function loadSample() {
    setContent(samples[scanType]);
    setError("");
  }

  const severityClass = result?.severity.toLowerCase() || "low";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Shield size={21} /></div><span>sentinel<span className="brand-dot">.</span></span></div>
        <div className="workspace-label">WORKSPACE</div>
        <nav>
          {[
            { name: "Overview", icon: Activity },
            { name: "Threat scanner", icon: Radar },
            { name: "Scan history", icon: Clock3 },
          ].map(({ name, icon: Icon }) => (
            <button key={name} className={activeNav === name ? "nav-item active" : "nav-item"} onClick={() => setActiveNav(name)}>
              <Icon size={17} /> {name}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="status-card"><span className="status-pulse" /> API service <strong>Local mode</strong><small>Heuristic engine · v1.0</small></div>
          <div className="profile"><div className="avatar">NG</div><div><strong>Security workspace</strong><small>Personal project</small></div></div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar"><div className="breadcrumb">Workspace <span>/</span> {activeNav}</div><div className="topbar-right"><span className="live-indicator"><i /> Analysis engine ready</span><div className="top-avatar">NG</div></div></header>
        <section className="page-heading"><div><div className="eyebrow"><Sparkles size={13} /> SECURITY INTELLIGENCE</div><h1>Threat analysis <span>center</span></h1><p>Inspect suspicious links and messages with explainable risk signals.</p></div><div className="date-chip"><Activity size={15} /> Local analysis</div></section>

        <section className="stats-grid">
          <Stat icon={<Radar />} label="Total scans" value={String(stats.total)} note="This session" />
          <Stat icon={<ShieldAlert />} label="Flagged scans" value={String(stats.flagged)} note="Score 20 or higher" />
          <Stat icon={<Activity />} label="Average risk score" value={`${stats.avg}/100`} note="Current session" />
          <Stat icon={<ShieldCheck />} label="Detection mode" value="Heuristic" note="Explainable signals" />
        </section>

        <div className="content-grid">
          <section className="panel scanner-panel">
            <div className="panel-heading"><div><div className="panel-kicker">SCANNER</div><h2>Analyze content</h2><p>Paste a URL, email, or suspicious message below.</p></div><div className="panel-icon"><Radar size={19} /></div></div>
            <div className="scan-tabs">
              <button className={scanType === "url" ? "scan-tab selected" : "scan-tab"} onClick={() => setScanType("url")}><Link2 size={16} /> URL</button>
              <button className={scanType === "email" ? "scan-tab selected" : "scan-tab"} onClick={() => setScanType("email")}><Mail size={16} /> Email</button>
              <button className={scanType === "message" ? "scan-tab selected" : "scan-tab"} onClick={() => setScanType("message")}><FileText size={16} /> Message</button>
            </div>
            <label className="input-label" htmlFor="scan-content">{scanType === "url" ? "SUSPICIOUS URL" : scanType === "email" ? "EMAIL CONTENT" : "MESSAGE CONTENT"}</label>
            <textarea id="scan-content" value={content} onChange={(event) => setContent(event.target.value)} placeholder={scanType === "url" ? "https://example.com/verify-account..." : "Paste suspicious content here..."} />
            <div className="input-footer"><span>{content.length.toLocaleString()} / 10,000 characters</span><button className="sample-button" onClick={loadSample}><UploadCloud size={14} /> Load sample</button></div>
            {error && <div className="error-message"><AlertTriangle size={15} /> {error}</div>}
            <button className="analyze-button" onClick={runScan} disabled={loading}><Radar size={17} /> {loading ? "Analyzing..." : "Run threat analysis"} <ArrowUpRight size={16} /></button>
            <div className="privacy-note"><ShieldCheck size={14} /> Content is analyzed in memory and is not saved by the API.</div>
          </section>

          <section className="panel result-panel">
            <div className="panel-heading"><div><div className="panel-kicker">ANALYSIS OUTPUT</div><h2>Risk assessment</h2><p>Signals and evidence from the latest scan.</p></div><div className="panel-icon"><Activity size={19} /></div></div>
            {!result ? <div className="empty-result"><div className="empty-orbit"><Shield size={32} /></div><h3>Waiting for analysis</h3><p>Your risk assessment will appear here after you run a scan.</p><div className="empty-points"><span><CheckCircle2 size={14} /> Explainable findings</span><span><CheckCircle2 size={14} /> Risk scoring</span></div></div> : <>
              <div className="risk-overview">
                <div className={`risk-ring ${severityClass}`}><div><strong>{result.risk_score}</strong><small>RISK SCORE</small></div></div>
                <div className="risk-copy"><span className={`severity-pill ${severityClass}`}>{result.severity} risk</span><h3>{result.severity === "Low" ? "Few warning signals found" : "Suspicious signals detected"}</h3><p>{result.summary}</p></div>
              </div>
              <div className="finding-header"><strong>Detected signals</strong><span>{result.findings.length} findings</span></div>
              <div className="findings-list">{result.findings.length ? result.findings.map((finding, index) => <div className="finding" key={index}><div className="finding-icon"><AlertTriangle size={15} /></div><div><strong>{finding.signal}</strong><p>{finding.evidence}</p></div><span>+{finding.points}</span></div>) : <div className="no-findings"><CheckCircle2 size={17} /> No configured warning patterns detected.</div>}</div>
              <div className="disclaimer"><AlertTriangle size={14} /> {result.disclaimer}</div>
            </>}
          </section>
        </div>

        <section className="panel history-panel">
          <div className="panel-heading compact"><div><div className="panel-kicker">ACTIVITY</div><h2>Recent scans</h2></div><span className="session-label">Current browser session</span></div>
          {history.length === 0 ? <div className="history-empty"><Clock3 size={17} /> Your recent scans will appear here.</div> : <div className="history-table"><div className="history-row history-head"><span>CONTENT</span><span>TIME</span><span>SEVERITY</span><span>SCORE</span></div>{history.map((item) => <div className="history-row" key={item.id}><span className="history-label">{item.label}</span><span>{item.time}</span><span><i className={`severity-dot ${item.severity.toLowerCase()}`} />{item.severity}</span><strong>{item.score}/100</strong></div>)}</div>}
        </section>
        <footer>Sentinel Security Intelligence <span>•</span> Heuristic analysis only — not a threat-intelligence verdict.</footer>
      </main>
    </div>
  );
}

function Stat({ icon, label, value, note }: { icon: React.ReactNode; label: string; value: string; note: string }) {
  return <div className="stat-card"><div className="stat-top"><span>{label}</span><i>{icon}</i></div><strong>{value}</strong><small>{note}</small></div>;
}

export default App;

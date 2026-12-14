import { Link } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { isThreatLog, since, threatCondition, websiteName } from "../store/engine";
import { MODEL_METRICS } from "../ml/predict";
import { MonitorCanvas, GlobeCanvas } from "../components/Canvases";
import { ConditionPill, fmtTime } from "../components/ui";

export default function Public() {
  const { db, user, publicOverview } = useApp();
  const now = Date.now();

  const active = publicOverview ? publicOverview.active_zones : db.websites.filter((w) => w.monitoringEnabled && w.status === "ACTIVE" && w.verificationStatus === "VERIFIED").length;
  const underAttack = publicOverview ? publicOverview.under_attack_zones : db.websites.filter((w) => w.underAttackMode).length;
  const totalWebsites = publicOverview ? publicOverview.total_websites : db.websites.length;
  const hourCount = publicOverview ? publicOverview.traffic_1h : since(db.logs, 3600e3, now).length;
  const threats1m = publicOverview ? publicOverview.threats_1m : since(db.logs, 60e3, now).filter(isThreatLog).length;
  const threatsToday = publicOverview ? publicOverview.threats_today : since(db.logs, 86400e3, now).filter(isThreatLog).length;
  const blocked = publicOverview ? publicOverview.blocked_ips : db.blocked.filter((b) => b.active).length;
  const cond = publicOverview ? publicOverview.condition : threatCondition(active, since(db.logs, 120e3, now).filter(isThreatLog).length, underAttack);
  const acc = publicOverview?.accuracy ?? MODEL_METRICS.accuracy ?? 99;
  const events = publicOverview ? publicOverview.events : db.logs.slice(0, 8);
  const threatArcs = publicOverview?.threat_arcs || [];

  return (
    <div className="public-page">
      <header className="public-nav">
        <Link to="/" className="public-brand">
          <img src="/trafiq-logo.png" alt="trafiQ Ai logo" className="trafiq-logo-img" />
          <span className="trafiq-wordmark"><span className="tq-main">trafiQ</span><span className="tq-ai">Ai</span></span>
        </Link>
        <nav>
          <a href="#home">Global Edge</a><a href="#region-earth">Region: Earth</a>
          <a href="#live">Live Telemetry</a><a href="#events">Security Stream</a>
        </nav>
        <div className="public-actions">
          {user ? <Link className="public-register" to="/dashboard">Open Console →</Link> : (
            <><Link className="public-login" to="/login">Log in</Link><Link className="public-register" to="/register">Start Free Protection</Link></>
          )}
        </div>
      </header>

      <main>
        <section className="public-hero" id="home">
          <div className="hero-copy">
            <span className="eyebrow">GLOBAL EDGE DDoS DEFENSE &amp; ML INTELLIGENCE</span>
            <h1>Connect, protect, and<br /><span>defend every zone</span><br />in real time.</h1>
            <p>Edge monitoring powered by a 5-Model Stacking Ensemble AI (Random Forest, Gradient Boosted XGB, KNN, RBF-SVM &amp; MLP Neural Network).
              Monitor live traffic waveforms, deploy CIDR WAF rules, triage automated incidents, and neutralize DDoS floods automatically.</p>
            <div className="hero-actions">
              {user ? <Link to="/live-monitor" className="public-register large">Launch Live Monitor</Link>
                : <Link to="/register" className="public-register large">Protect Your Website</Link>}
              <a href="#live" className="public-secondary">Inspect Live Signals ↓</a>
              <ConditionPill condition={cond} />
            </div>
          </div>
        </section>

        <section className="region-earth-section" id="region-earth">
          <div className="region-horizon-bar"></div>
          <div className="region-earth-header">
            <h2>Region: Earth</h2>
            <p>One smart AI security network for traffic + DDoS defense — inspecting every flow close to your zones.</p>
          </div>
          <div className="region-earth-stage">
            <div className="earth-callout left"><strong>{acc}% AI Precision</strong><span>True 5-Model Stacking Ensemble combining Random Forest, XGB-GBDT, KNN, SVM &amp; MLP with XAI attribution.</span></div>
            <GlobeCanvas condition={cond} threatArcs={threatArcs} className="region-globe-canvas" width={640} height={520} />
            <div className="earth-callout right"><strong>Autonomous Edge Shield</strong><span>Detects HTTP, SYN, UDP &amp; Slowloris floods in milliseconds with CIDR WAF rules, incident clustering &amp; auto-blocking.</span></div>
            <div className="region-bottom-fade"></div>
          </div>
        </section>

        <section className="public-stats" id="live">
          <div className="public-stat accent"><span>ACTIVE ZONES</span><strong>{active}</strong><small>Edge-protected</small></div>
          <div className="public-stat"><span>TOTAL WEBSITES</span><strong>{totalWebsites}</strong><small>Registered domains</small></div>
          <div className="public-stat"><span>TRAFFIC / HOUR</span><strong>{hourCount.toLocaleString()}</strong><small>Inspected edge flows</small></div>
          <div className="public-stat danger"><span>THREATS TODAY</span><strong>{threatsToday.toLocaleString()}</strong><small>DDoS &amp; malicious events</small></div>
          <div className="public-stat"><span>BLOCKED IPS</span><strong>{blocked}</strong><small>Mitigation rules active</small></div>
          <div className="public-stat"><span>AI ACCURACY</span><strong>{acc}%</strong><small>5-Model Stacking ML</small></div>
        </section>

        <section className="public-grid">
          <div className="public-panel">
            <div className="panel-heading"><div><span className="eyebrow">RUNNING TELEMETRY WAVEFORM</span><h2>Live platform traffic</h2></div><ConditionPill condition={cond} short /></div>
            <div className="live-canvas-box"><MonitorCanvas label="EDGE TRAFFIC STREAM" mode="traffic" condition={cond} base={hourCount / 60} threat={threats1m} /></div>
          </div>
          <div className="public-panel">
            <div className="panel-heading"><div><span className="eyebrow">ANOMALY &amp; FLOOD SIGNAL</span><h2>Threat signals</h2></div><span className="cf-cloud-pill">AI Guard</span></div>
            <div className="live-canvas-box"><MonitorCanvas label="DDoS & ANOMALY SIGNAL" mode="threat" condition={cond} base={threats1m} threat={threats1m} /></div>
          </div>
          <div className="public-panel">
            <div className="panel-heading"><div><span className="eyebrow">EDGE SERVICES</span><h2>Platform health</h2></div></div>
            <div className="health-list">
              <div><span><i className="health-dot"></i>Node.js + SQLite Backend</span><strong>ONLINE</strong></div>
              <div><span><i className="health-dot"></i>5-Model Stacking AI</span><strong>{acc}% READY</strong></div>
              <div><span><i className="health-dot"></i>CIDR WAF &amp; Rate Limiter</span><strong>ACTIVE</strong></div>
              <div><span><i className="health-dot"></i>Incident Auto-Clustering</span><strong>ENFORCED</strong></div>
              <div><span><i className="health-dot"></i>Under Attack Zones</span><strong>{underAttack}</strong></div>
            </div>
          </div>
        </section>

        <section className="public-panel public-activity" id="events">
          <div className="panel-heading">
            <div><span className="eyebrow">RECENT EDGE SECURITY EVENTS</span><h2>Aggregated threat &amp; mitigation stream</h2></div>
            <span className="muted" style={{ fontSize: 11 }}>Private source IPs and account data are anonymized publicly.</span>
          </div>
          <div className="public-table">
            <div className="table-row table-head"><span>TIME</span><span>ZONE</span><span>VECTOR</span><span>ORIGIN</span><span>VERDICT</span><span>ACTION</span></div>
            {events.length ? events.map((ev) => (
              <div className="table-row" key={ev.id}>
                <span>{fmtTime(ev.timestamp)}</span>
                <span>{ev.websiteName || websiteName(db, ev.websiteId, "Platform Edge")}</span>
                <span>{ev.attackType || "Normal Flow"}</span>
                <span>{ev.country || "Global"}</span>
                <span className={isThreatLog(ev) ? "danger-text" : "safe-text"}><strong>{ev.prediction}</strong></span>
                <span><em className={`mini-pill ${ev.actionTaken === "BLOCKED" ? "badge-danger" : ev.actionTaken === "CHALLENGED" ? "badge-warn" : "badge-ok"}`}>{ev.actionTaken}</em></span>
              </div>
            )) : <div className="empty-public">No public edge activity recorded yet. Live traffic from verified active websites appears here automatically.</div>}
          </div>
        </section>

        <section className="public-about" id="about">
          <span className="eyebrow">ARCHITECTURE</span>
          <h2>Security visibility without exposing private data.</h2>
          <p>trafiQ Ai combines multi-zone management, CIDR WAF rules, automated incident response playbooks, and Under Attack controls with real-time 5-model flow classification,
            Explainable AI telemetry, automated IP mitigation, and role-isolated dashboards.</p>
        </section>
      </main>
      <footer className="public-footer"><span>© trafiQ Ai Security Platform</span><span>5-Model Stacking Ensemble · Node.js + SQLite · Real-Time SSE</span></footer>
    </div>
  );
}

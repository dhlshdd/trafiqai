import { Link } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { isThreatLog, since, threatCondition, websiteName } from "../store/engine";
import { MODEL_METRICS } from "../ml/meta";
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
            <span className="hero-version"><i /> AI-POWERED EDGE SECURITY · LIVE</span>
            <h1>Your websites,<br /><span>under control.</span><br /><em>One intelligent shield.</em></h1>
            <p>See every request. Detect abnormal traffic. Stop DDoS attacks before they disrupt your service — from one clear security workspace.</p>
            <div className="hero-actions">
              {user ? <Link to="/live-monitor" className="public-register large">Open security console <b>↗</b></Link>
                : <Link to="/register" className="public-register large">Protect your website <b>↗</b></Link>}
              <a href="#live" className="public-secondary">Explore live network <span>↓</span></a>
            </div>
            <div className="hero-footnote"><span className="hero-live-dot" /> 5-model AI detection <i /> Real-time traffic monitoring <i /> Automated mitigation</div>
          </div>
          <div className="hero-visual" aria-label="trafiQ security dashboard preview">
            <div className="hero-orbit hero-orbit-one" /><div className="hero-orbit hero-orbit-two" />
            <div className="preview-window">
              <div className="preview-top"><span className="preview-brand"><img src="/trafiq-logo.png" alt="trafiQ Ai logo" className="preview-logo-img" /> trafiQ <small>AI SECURITY</small></span><span className="preview-live"><i /> SYSTEM LIVE</span><span className="preview-avatar">TQ</span></div>
              <div className="preview-heading"><div><small>OVERVIEW / EDGE NETWORK</small><strong>Good morning, operator.</strong></div><span className="preview-period">Last 24 hours⌄</span></div>
              <div className="preview-kpis">
                <div><small>REQUESTS INSPECTED</small><strong>2.48M</strong><em>↗ 12.8%</em></div>
                <div><small>THREATS MITIGATED</small><strong>1,284</strong><em className="preview-blue">Protected</em></div>
                <div><small>ACTIVE ZONES</small><strong>08</strong><em>All operational</em></div>
              </div>
              <div className="preview-chart-head"><span>Traffic overview</span><small><i /> LIVE TRAFFIC</small></div>
              <div className="preview-chart"><div className="chart-y"><span>60k</span><span>40k</span><span>20k</span><span>0</span></div><svg viewBox="0 0 520 130" preserveAspectRatio="none" role="img" aria-label="Illustrative traffic chart"><defs><linearGradient id="heroChartFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="#3b82f6" stopOpacity=".28"/><stop offset="1" stopColor="#3b82f6" stopOpacity="0"/></linearGradient></defs><path d="M0 100 C25 92 35 94 55 76 S92 86 115 68 S148 78 170 58 S204 76 225 62 S255 44 278 58 S310 72 330 42 S365 54 385 35 S420 53 442 28 S480 43 520 12 L520 130 L0 130Z" fill="url(#heroChartFill)"/><path d="M0 100 C25 92 35 94 55 76 S92 86 115 68 S148 78 170 58 S204 76 225 62 S255 44 278 58 S310 72 330 42 S365 54 385 35 S420 53 442 28 S480 43 520 12" fill="none" stroke="#60a5fa" strokeWidth="2.5" vectorEffect="non-scaling-stroke"/></svg></div>
              <div className="preview-bottom"><span><i className="preview-status-dot" /> Edge network healthy</span><span>Updated just now</span></div>
            </div>
            <div className="preview-float"><span className="float-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2.5 4.5 5.8v5.6c0 4.9 3.2 9.3 7.5 10.6 4.3-1.3 7.5-5.7 7.5-10.6V5.8L12 2.5z" /><path d="M9.5 12.2 11.3 14l3.6-4" /></svg></span><div><small>AI THREAT DETECTION</small><strong>Threat blocked</strong><span>Suspicious traffic neutralized</span></div><b>✓</b></div>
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

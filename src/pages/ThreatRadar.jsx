import { useApp } from "../store/AppContext";
import { countBy, isThreatLog, scopedBlocked, scopedLogs, since, threatCondition, userWebsites } from "../store/engine";
import { GlobeCanvas } from "../components/Canvases";
import { ConditionPill, LogTable, PageHeader, Stat } from "../components/ui";

const COORDS = {
  "India": { lat: 19.07, lon: 72.87 }, "United States": { lat: 39.82, lon: -98.58 },
  "Germany": { lat: 50.11, lon: 8.68 }, "Brazil": { lat: -23.55, lon: -46.63 },
  "Singapore": { lat: 1.35, lon: 103.81 }, "United Kingdom": { lat: 51.5, lon: -0.12 },
  "Japan": { lat: 35.67, lon: 139.65 }, "Netherlands": { lat: 52.37, lon: 4.89 },
  "Russia": { lat: 55.75, lon: 37.61 }, "China": { lat: 31.23, lon: 121.47 },
  "Vietnam": { lat: 21.02, lon: 105.83 }, "France": { lat: 48.85, lon: 2.35 },
};

export default function ThreatRadar() {
  const { db, user } = useApp();
  const websites = userWebsites(db, user);
  const threats = scopedLogs(db, user).filter(isThreatLog);
  const recent = since(threats, 120e3).length;
  const active = websites.filter((w) => w.monitoringEnabled && w.status === "ACTIVE").length;
  const underAttack = websites.filter((w) => w.underAttackMode).length;
  const blocked = scopedBlocked(db, user).filter((b) => b.active).length;
  const cond = threatCondition(active, recent, underAttack);
  const sigs = countBy(threats, (l) => l.attackType).slice(0, 6);
  const countries = countBy(threats, (l) => l.country).slice(0, 6);
  const threatArcs = countries.map((c) => ({ country: c.key, count: c.count, ...(COORDS[c.key] || { lat: 40.71, lon: -74 }) }));

  return (
    <>
      <PageHeader kicker="GLOBAL THREAT INTELLIGENCE" title="trafiQ Ai Threat Radar" right={<ConditionPill condition={cond} short />}>
        Live 3D interactive edge network globe with real-time attack origin arcs, vector classification, and geographic threat distribution.
      </PageHeader>
      <div className="stats-grid">
        <Stat label="TOTAL THREATS" value={threats.length} danger meta="All flagged flows" />
        <Stat label="RECENT (2M)" value={recent} danger meta="Triggers alert state" />
        <Stat label="ACTIVE ZONES" value={active} meta={`${underAttack} under attack`} />
        <Stat label="BLOCKED IPS" value={blocked} meta="Mitigation rules" />
      </div>
      <div className="dashboard-grid">
        <div className="panel" style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", minHeight: 430 }}>
          <div className="panel-header" style={{ width: "100%" }}><div><span className="page-kicker">REGION: EARTH</span><h2>Interactive Edge Globe</h2></div></div>
          <div style={{ width: "100%", maxWidth: 390, height: 340, position: "relative" }}>
            <GlobeCanvas condition={cond} threatArcs={threatArcs} width={390} height={340} style={{ width: "100%", height: "100%", cursor: "grab", touchAction: "none" }} />
          </div>
        </div>
        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">ATTACK CLASSIFICATION</span><h2>Detected Threat Vectors &amp; Origins</h2></div></div>
          <div className="two-col-grid">
            <div>
              <h3 style={{ fontSize: 13, marginBottom: 10 }}>Top Attack Signatures</h3>
              {sigs.length ? sigs.map((s) => <div className="ratio-row" key={s.key}><span>{s.key}</span><strong className="danger-text">{s.count}</strong></div>)
                : <p style={{ fontSize: 12, color: "var(--muted)" }}>No attack vectors captured yet.</p>}
            </div>
            <div>
              <h3 style={{ fontSize: 13, marginBottom: 10 }}>Top Origin Regions</h3>
              {countries.length ? countries.map((s) => <div className="ratio-row" key={s.key}><span>{s.key}</span><strong>{s.count}</strong></div>)
                : <p style={{ fontSize: 12, color: "var(--muted)" }}>No origin regions captured yet.</p>}
            </div>
          </div>
          <h3 style={{ fontSize: 13, margin: "20px 0 10px" }}>Recent Threat Events</h3>
          <LogTable db={db} logs={threats.slice(0, 10)} cols={["time", "zone", "source", "signature", "country", "action"]} empty="No threats recorded yet." />
        </div>
      </div>
    </>
  );
}

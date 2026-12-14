import { useEffect, useRef } from "react";
import MonitorGraph from "../lib/canvas/MonitorGraph";
import EdgeGlobe from "../lib/canvas/EdgeGlobe";

/** React wrapper around the original monitor.js waveform engine. */
export function MonitorCanvas({ label, mode = "traffic", condition = "STANDBY", base = 0, threat = 0, id }) {
  const ref = useRef(null);
  const graph = useRef(null);
  useEffect(() => {
    graph.current = new MonitorGraph(ref.current, { label, mode, condition });
    return () => graph.current && graph.current.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [label, mode]);
  useEffect(() => {
    if (graph.current) graph.current.setCondition(condition, Number(base) || 0, Number(threat) || 0);
  }, [condition, base, threat]);
  return <canvas ref={ref} id={id} />;
}

/** React wrapper around the original globe.js "Region: Earth" globe. */
export function GlobeCanvas({ condition = "NORMAL", threatArcs = [], width = 640, height = 520, className, style }) {
  const ref = useRef(null);
  const globe = useRef(null);
  useEffect(() => {
    globe.current = new EdgeGlobe(ref.current, { condition, threatArcs });
    return () => globe.current && globe.current.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => { if (globe.current) globe.current.setCondition(condition, threatArcs); }, [condition, threatArcs]);
  return <canvas ref={ref} width={width} height={height} className={className} style={style} />;
}

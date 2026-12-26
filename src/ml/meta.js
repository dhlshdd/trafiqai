import metrics from "./model/metrics.json";

export const THREAT_LABELS = new Set(["MALICIOUS", "DDOS"]);
export const MODEL_METRICS = metrics;

export function isThreatLabel(label) {
  return THREAT_LABELS.has(String(label || "").trim().toUpperCase());
}

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { RAW_FEATURE_NAMES, extractFeatureVector } from "./features.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CSV = path.resolve(__dirname, "../../public/sample-traffic.csv");

// Deterministic PRNG (Mulberry32) so training & dataset augmentation are reproducible
export function makeRng(seed = 20261213) {
  let s = seed >>> 0;
  return () => {
    s += 0x6d2b79f5;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randn(rng) {
  const u1 = Math.max(rng(), 1e-9);
  const u2 = rng();
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

function clamp(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

/** Infer multi-class vector label for binary DDoS rows in sample-traffic.csv */
function inferVectorClass(rawMap, binaryLabel) {
  if (String(binaryLabel).trim().toLowerCase() !== "ddos") return "Normal";
  const pps = rawMap["Flow Packets/s"] || 0;
  const bps = rawMap["Flow Bytes/s"] || 0;
  const fwdMean = rawMap["Fwd Packet Length Mean"] || 0;
  const bwdPkts = rawMap["Total Backward Packets"] || 0;
  const dur = rawMap["Flow Duration"] || 0;

  if (dur > 800_000 && pps < 200) return "Slowloris";
  if (fwdMean <= 140 && bwdPkts <= 3 && pps >= 8000) return "SYN_Flood";
  if (bps >= 25_000_000 && fwdMean >= 650) return "UDP_Amplification";
  if (pps < 5000 && fwdMean < 300) return "Botnet_Probe";
  return "HTTP_Flood";
}

function buildFlow(rng, params) {
  const dur = clamp(params.durMean + randn(rng) * params.durStd, 120, 12_000_000);
  const fwdPkts = Math.round(clamp(params.fwdMeanPkts + randn(rng) * params.fwdStdPkts, 1, 1500));
  const bwdPkts = Math.round(clamp(params.bwdMeanPkts + randn(rng) * params.bwdStdPkts, 0, 800));
  const fwdLen = clamp(params.fwdLenMean + randn(rng) * params.fwdLenStd, 40, 1460);
  const bwdLen = bwdPkts > 0 ? clamp(params.bwdLenMean + randn(rng) * params.bwdLenStd, 40, 1480) : 0;
  const totalFwd = Math.round(fwdPkts * fwdLen * 100) / 100;
  const totalBwd = Math.round(bwdPkts * bwdLen * 100) / 100;
  const sec = Math.max(dur / 1_000_000, 1e-4);
  const totalPkts = Math.max(fwdPkts + bwdPkts, 1);
  const pktMean = (totalFwd + totalBwd) / totalPkts;
  const pktStd = clamp(params.pktStdMean + randn(rng) * params.pktStdStd, 4, 650);

  return {
    "Flow Duration": Math.round(dur * 100) / 100,
    "Total Fwd Packets": fwdPkts,
    "Total Backward Packets": bwdPkts,
    "Total Length of Fwd Packets": totalFwd,
    "Total Length of Bwd Packets": totalBwd,
    "Fwd Packet Length Mean": Math.round(fwdLen * 100) / 100,
    "Bwd Packet Length Mean": Math.round(bwdLen * 100) / 100,
    "Flow Bytes/s": Math.round(((totalFwd + totalBwd) / sec) * 100) / 100,
    "Flow Packets/s": Math.round((totalPkts / sec) * 100) / 100,
    "Packet Length Mean": Math.round(pktMean * 100) / 100,
    "Packet Length Std": Math.round(pktStd * 100) / 100,
    "Packet Length Variance": Math.round(pktStd * pktStd * 100) / 100,
  };
}

/**
 * Load sample-traffic.csv + synthesize realistic multi-class & boundary traffic
 * (including Flash Crowd benign spikes, Slowloris low-and-slow, Botnet Probes,
 * and subtle boundary overlap so metrics reflect real-world generalization).
 */
export function buildTrainingDataset({ csvPath = DEFAULT_CSV, feedbackRows = [], seed = 20261213 } = {}) {
  const rng = makeRng(seed);
  const records = [];

  if (fs.existsSync(csvPath)) {
    const lines = fs.readFileSync(csvPath, "utf8").replace(/\r/g, "").split("\n").filter((l) => l.trim());
    const headers = lines[0].split(",").map((h) => h.trim().replace(/^"|"$/g, ""));
    for (let i = 1; i < lines.length; i++) {
      const cells = lines[i].split(",");
      const raw = {};
      headers.forEach((h, j) => {
        if (h === "Label") return;
        const n = parseFloat(cells[j]);
        raw[h] = Number.isFinite(n) ? n : 0;
      });
      const labelStr = (cells[headers.indexOf("Label")] || "Normal").trim();
      const isDdos = labelStr.toLowerCase() === "ddos" ? 1 : 0;
      const vectorClass = inferVectorClass(raw, labelStr);
      records.push({
        features: extractFeatureVector(raw),
        raw,
        y: isDdos,
        vectorClass,
        source: "sample-csv",
      });
    }
  }

  // Augment with realistic multi-class & boundary scenarios (1,600 rows)
  const scenarios = [
    // Benign Flash Crowd (high packet rate & high bytes, BUT healthy bidirectional responses!)
    {
      count: 260,
      y: 0,
      vectorClass: "Normal",
      params: { durMean: 18000, durStd: 9500, fwdMeanPkts: 48, fwdStdPkts: 20, bwdMeanPkts: 52, bwdStdPkts: 22, fwdLenMean: 420, fwdLenStd: 140, bwdLenMean: 820, bwdLenStd: 240, pktStdMean: 210, pktStdStd: 65 },
    },
    // Benign API / Streaming burst (moderate asymmetry, high duration)
    {
      count: 200,
      y: 0,
      vectorClass: "Normal",
      params: { durMean: 95000, durStd: 45000, fwdMeanPkts: 28, fwdStdPkts: 14, bwdMeanPkts: 34, bwdStdPkts: 18, fwdLenMean: 280, fwdLenStd: 90, bwdLenMean: 740, bwdLenStd: 220, pktStdMean: 140, pktStdStd: 50 },
    },
    // Slowloris (long duration, many small keep-alive fwd packets, almost no bwd response)
    {
      count: 320,
      y: 1,
      vectorClass: "Slowloris",
      params: { durMean: 2_800_000, durStd: 1_100_000, fwdMeanPkts: 36, fwdStdPkts: 16, bwdMeanPkts: 1.4, bwdStdPkts: 1.1, fwdLenMean: 88, fwdLenStd: 38, bwdLenMean: 52, bwdLenStd: 20, pktStdMean: 42, pktStdStd: 22 },
    },
    // Botnet Probe / Low-rate HTTP Brute Force (borderline rate, asymmetric, repetitive paths)
    {
      count: 280,
      y: 1,
      vectorClass: "Botnet_Probe",
      params: { durMean: 14000, durStd: 8000, fwdMeanPkts: 32, fwdStdPkts: 15, bwdMeanPkts: 2.2, bwdStdPkts: 1.6, fwdLenMean: 210, fwdLenStd: 75, bwdLenMean: 68, bwdLenStd: 28, pktStdMean: 115, pktStdStd: 48 },
    },
    // HTTP Flood (borderline + intense)
    {
      count: 200,
      y: 1,
      vectorClass: "HTTP_Flood",
      params: { durMean: 2600, durStd: 1800, fwdMeanPkts: 130, fwdStdPkts: 52, bwdMeanPkts: 2.1, bwdStdPkts: 1.6, fwdLenMean: 490, fwdLenStd: 140, bwdLenMean: 86, bwdLenStd: 35, pktStdMean: 245, pktStdStd: 70 },
    },
    // SYN Flood
    {
      count: 180,
      y: 1,
      vectorClass: "SYN_Flood",
      params: { durMean: 850, durStd: 550, fwdMeanPkts: 135, fwdStdPkts: 55, bwdMeanPkts: 0.4, bwdStdPkts: 0.8, fwdLenMean: 64, fwdLenStd: 12, bwdLenMean: 48, bwdLenStd: 12, pktStdMean: 28, pktStdStd: 14 },
    },
    // UDP Amplification
    {
      count: 160,
      y: 1,
      vectorClass: "UDP_Amplification",
      params: { durMean: 2200, durStd: 1200, fwdMeanPkts: 185, fwdStdPkts: 65, bwdMeanPkts: 1.0, bwdStdPkts: 1.1, fwdLenMean: 1080, fwdLenStd: 210, bwdLenMean: 64, bwdLenStd: 22, pktStdMean: 390, pktStdStd: 95 },
    },
  ];

  for (const sc of scenarios) {
    for (let i = 0; i < sc.count; i++) {
      const raw = buildFlow(rng, sc.params);
      // Add realistic 1.5% label ambiguity on overlapping edge cases
      const flip = rng() < 0.015;
      const y = flip ? 1 - sc.y : sc.y;
      const vectorClass = flip ? (y === 0 ? "Normal" : "Botnet_Probe") : sc.vectorClass;
      records.push({
        features: extractFeatureVector(raw),
        raw,
        y,
        vectorClass,
        source: "augmented",
      });
    }
  }

  // Incorporate human-labeled feedback rows (weighted x3 so active learning adapts fast!)
  for (const fb of feedbackRows) {
    const src = fb.featuresJson ?? fb.features;
    const raw = typeof src === "string" ? JSON.parse(src) : src;
    if (!raw || typeof raw !== "object") continue;
    const isThreat = String(fb.correctedLabel || "").toUpperCase() !== "NORMAL";
    const vecClass = fb.correctedVector || (isThreat ? "HTTP_Flood" : "Normal");
    const row = {
      features: extractFeatureVector(raw),
      raw,
      y: isThreat ? 1 : 0,
      vectorClass: vecClass,
      source: "feedback",
    };
    records.push(row, row, row);
  }

  // Deterministic shuffle
  for (let i = records.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [records[i], records[j]] = [records[j], records[i]];
  }

  return records;
}

export function computeFeatureBaseline(records) {
  const groups = { Normal: [], DDoS: [] };
  for (const r of records) {
    groups[r.y === 1 ? "DDoS" : "Normal"].push(r.raw);
  }
  const out = {};
  for (const [label, rows] of Object.entries(groups)) {
    const mean = {};
    const std = {};
    const median = {};
    for (const f of RAW_FEATURE_NAMES) {
      const vals = rows.map((r) => Number(r[f] ?? 0)).sort((a, b) => a - b);
      const n = vals.length || 1;
      const m = vals.reduce((a, b) => a + b, 0) / n;
      const v = vals.reduce((a, b) => a + (b - m) ** 2, 0) / n;
      mean[f] = m;
      std[f] = Math.sqrt(v) || 1;
      median[f] = vals[Math.floor(n / 2)] ?? 0;
    }
    out[label] = { mean, std, median };
  }
  return out;
}

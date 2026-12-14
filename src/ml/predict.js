// Browser parity inference for the 5-Model Stacking Ensemble + Multi-Class Attack Vector Forest.
// Mirrors server/ml/predict.js & server/ml/features.js exactly.
import ensemble from "./model/ensemble_model.json";
import baseline from "./model/feature_baseline.json";
import metrics from "./model/metrics.json";

export const THREAT_LABELS = new Set(["MALICIOUS", "DDOS"]);
export const FEATURE_NAMES = [
  "Flow Duration",
  "Total Fwd Packets",
  "Total Backward Packets",
  "Total Length of Fwd Packets",
  "Total Length of Bwd Packets",
  "Fwd Packet Length Mean",
  "Bwd Packet Length Mean",
  "Flow Bytes/s",
  "Flow Packets/s",
  "Packet Length Mean",
  "Packet Length Std",
  "Packet Length Variance",
];
export const ALL_FEATURE_NAMES = ensemble.features || FEATURE_NAMES;
export const MODEL_METRICS = metrics;

export const ATTACK_CLASSES = ensemble.attack_classes || [
  "Normal",
  "HTTP_Flood",
  "SYN_Flood",
  "UDP_Amplification",
  "Slowloris",
  "Botnet_Probe",
];

export const ATTACK_LABELS_DISPLAY = {
  Normal: "Normal Flow",
  HTTP_Flood: "Volumetric HTTP Flood",
  SYN_Flood: "SYN / ACK Flood",
  UDP_Amplification: "UDP Amplification Burst",
  Slowloris: "Slowloris Connection Exhaustion",
  Botnet_Probe: "Botnet Scan / Anomalous Probe",
};

export function isThreatLabel(label) {
  return THREAT_LABELS.has(String(label || "").trim().toUpperCase());
}

const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));
const round = (n, d = 2) => Math.round(n * 10 ** d) / 10 ** d;
const LOG_INDICES = new Set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15]);

function extractFeatureVector(input) {
  const get = (name) => {
    const val = Array.isArray(input) ? input[FEATURE_NAMES.indexOf(name)] : input?.[name];
    const n = Number(val);
    return Number.isFinite(n) ? Math.max(0, n) : 0;
  };
  let flowDuration = get("Flow Duration");
  const fwdPkts = get("Total Fwd Packets");
  const bwdPkts = get("Total Backward Packets");
  const fwdBytes = get("Total Length of Fwd Packets");
  const bwdBytes = get("Total Length of Bwd Packets");
  let fwdMean = get("Fwd Packet Length Mean");
  const bwdMean = get("Bwd Packet Length Mean");
  const flowBytesS = get("Flow Bytes/s");
  const flowPktsS = get("Flow Packets/s");
  let pktMean = get("Packet Length Mean");
  const pktStd = get("Packet Length Std");
  const pktVar = get("Packet Length Variance");

  if (fwdMean === 0 && fwdPkts > 0 && fwdBytes > 0) fwdMean = fwdBytes / fwdPkts;
  if (pktMean === 0 && fwdPkts + bwdPkts > 0 && fwdBytes + bwdBytes > 0) pktMean = (fwdBytes + bwdBytes) / (fwdPkts + bwdPkts);
  if (flowDuration === 0 && flowPktsS > 0 && fwdPkts + bwdPkts > 0) flowDuration = ((fwdPkts + bwdPkts) / flowPktsS) * 1e6;

  const totalPkts = Math.max(fwdPkts + bwdPkts, 1);
  const totalBytes = fwdBytes + bwdBytes;
  return [
    flowDuration, fwdPkts, bwdPkts, fwdBytes, bwdBytes, fwdMean, bwdMean,
    flowBytesS, flowPktsS, pktMean, pktStd, pktVar,
    (fwdPkts + 1) / (bwdPkts + 1),
    (fwdBytes + 1) / (bwdBytes + 1),
    (fwdPkts - bwdPkts) / totalPkts,
    totalBytes / totalPkts,
  ];
}

function standardize(vec, scaler) {
  return vec.map((v, i) => {
    const lv = LOG_INDICES.has(i) ? Math.log1p(Math.max(0, v)) : v;
    const std = scaler.std[i] > 1e-6 ? scaler.std[i] : 1;
    return (lv - scaler.mean[i]) / std;
  });
}

function predictForestProbs(trees, x, numClasses) {
  const probs = new Array(numClasses).fill(0);
  for (const tree of trees) {
    let idx = 0;
    while (tree.l[idx] !== -1) idx = x[tree.f[idx]] <= tree.t[idx] ? tree.l[idx] : tree.r[idx];
    const counts = tree.v[idx];
    const tot = counts.reduce((a, b) => a + b, 0) || 1;
    for (let c = 0; c < numClasses; c++) probs[c] += (counts[c] || 0) / tot;
  }
  const m = trees.length || 1;
  return probs.map((p) => p / m);
}

function predictGBDTProb(gbdt, x) {
  let s = gbdt.baseLogit;
  for (const tree of gbdt.trees) {
    let idx = 0;
    while (tree.l[idx] !== -1) idx = x[tree.f[idx]] <= tree.t[idx] ? tree.l[idx] : tree.r[idx];
    s += gbdt.lr * tree.w[idx];
  }
  return sigmoid(s);
}

function predictKNNProb(knn, xStd) {
  const dists = knn.prototypes.map((p) => {
    let d2 = 0;
    for (let j = 0; j < xStd.length; j++) d2 += (xStd[j] - p.x[j]) ** 2;
    return { d: Math.sqrt(d2), y: p.y };
  });
  dists.sort((a, b) => a.d - b.d);
  let wPos = 0, wTot = 0;
  for (const item of dists.slice(0, knn.k)) {
    const w = 1 / (item.d + 0.15);
    wTot += w;
    if (item.y === 1) wPos += w;
  }
  return wTot > 0 ? wPos / wTot : 0.5;
}

function predictSVMProb(svm, xStd) {
  const m = svm.rffB.length;
  const scale = Math.sqrt(2 / m);
  let s = svm.b;
  for (let i = 0; i < m; i++) {
    let dot = svm.rffB[i];
    const row = svm.rffW[i];
    for (let j = 0; j < xStd.length; j++) dot += row[j] * xStd[j];
    s += svm.w[i] * scale * Math.cos(dot);
  }
  for (let j = 0; j < xStd.length; j++) s += svm.w[m + j] * (xStd[j] * 0.5);
  return sigmoid(svm.plattA * s + svm.plattB);
}

function predictMLPProb(mlp, xStd) {
  const a1 = mlp.W1.map((row, i) => {
    let s = mlp.b1[i];
    for (let j = 0; j < xStd.length; j++) s += row[j] * xStd[j];
    return s > 0 ? s : 0.01 * s;
  });
  const a2 = mlp.W2.map((row, i) => {
    let s = mlp.b2[i];
    for (let j = 0; j < a1.length; j++) s += row[j] * a1[j];
    return s > 0 ? s : 0.01 * s;
  });
  let z3 = mlp.b3;
  for (let i = 0; i < a2.length; i++) z3 += mlp.W3[i] * a2[i];
  return sigmoid(z3);
}

function computeExplanations(rawMap) {
  const normal = baseline.Normal || baseline.NORMAL || baseline.BENIGN;
  const ddos = baseline.DDoS;
  if (!normal || !ddos) return [];
  const items = FEATURE_NAMES.map((name) => {
    const val = Number(rawMap[name] ?? 0);
    const bMean = Number(normal.mean[name] ?? 0);
    const bStd = Math.max(Number(normal.std[name] ?? 1), 1e-6);
    const dMean = Number(ddos.mean[name] ?? 0);
    const dStd = Math.max(Number(ddos.std[name] ?? 1), 1e-6);
    const zNormal = Math.abs(val - bMean) / bStd + Math.abs(Math.log1p(Math.max(0, val)) - Math.log1p(Math.max(0, bMean)));
    const zDdos = Math.abs(val - dMean) / dStd + Math.abs(Math.log1p(Math.max(0, val)) - Math.log1p(Math.max(0, dMean)));
    const lean = zNormal - zDdos;
    return {
      feature: name,
      value: round(val),
      normal_avg: round(bMean),
      ddos_avg: round(dMean),
      impact: round(Math.abs(lean)),
      leans: lean > 0 ? "DDoS" : "Normal",
    };
  });
  items.sort((a, b) => b.impact - a.impact);
  return items.slice(0, 6);
}

export function predictSample(features) {
  const vec = extractFeatureVector(features);
  const xStd = standardize(vec, ensemble.scaler);

  const pRF = predictForestProbs(ensemble.models.RF.trees, vec, 2)[1];
  const pXGB = predictGBDTProb(ensemble.models.XGB, vec);
  const pKNN = predictKNNProb(ensemble.models.KNN, xStd);
  const pSVM = predictSVMProb(ensemble.models.SVM, xStd);
  const pMLP = predictMLPProb(ensemble.models.MLP, xStd);

  const baseProbs = { RF: pRF, XGB: pXGB, KNN: pKNN, SVM: pSVM, MLP: pMLP };
  const keys = ["RF", "XGB", "KNN", "SVM", "MLP"];
  let z = ensemble.meta.bias;
  keys.forEach((k, i) => { z += ensemble.meta.weights[i] * baseProbs[k]; });
  const threatProb = sigmoid(z);
  const isThreat = threatProb >= 0.5;
  const prediction = isThreat ? "DDoS" : "Normal";
  const confidence = round((isThreat ? threatProb : 1 - threatProb) * 100);
  const threatScore = round(threatProb * 100);

  const vecProbs = predictForestProbs(ensemble.vectorForest.trees, vec, ATTACK_CLASSES.length);
  let bestVectorIdx = 0;
  if (isThreat) {
    bestVectorIdx = 1;
    for (let c = 2; c < vecProbs.length; c++) if (vecProbs[c] > vecProbs[bestVectorIdx]) bestVectorIdx = c;
  }
  const attackClass = isThreat ? ATTACK_CLASSES[bestVectorIdx] : "Normal";
  const attackSignature = ATTACK_LABELS_DISPLAY[attackClass] || attackClass;

  const baseVotes = {};
  let agreeCount = 0;
  for (const k of keys) {
    const p = baseProbs[k];
    const lbl = p >= 0.5 ? "DDoS" : "Normal";
    if (lbl === prediction) agreeCount++;
    baseVotes[k] = { label: lbl, confidence: round((p >= 0.5 ? p : 1 - p) * 100), threat_prob: round(p * 100) };
  }

  const rawMap = Object.fromEntries(FEATURE_NAMES.map((n, i) => [n, vec[i]]));
  return {
    prediction,
    confidence,
    threat_score: threatScore,
    is_threat: isThreat,
    attack_class: attackClass,
    attack_signature: attackSignature,
    vector_probabilities: Object.fromEntries(ATTACK_CLASSES.map((c, i) => [c, round(vecProbs[i] * 100, 1)])),
    consensus: `${agreeCount}/${keys.length}`,
    base_votes: baseVotes,
    explanations: computeExplanations(rawMap),
  };
}

function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
      else inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

export function analyzeCsvText(text, maxRows = 500) {
  const lines = text.replace(/\r/g, "").split("\n").filter((l) => l.trim());
  if (lines.length < 2) throw new Error("Uploaded CSV contains no data rows.");
  const headers = parseCsvLine(lines[0]).map((h) => h.replace(/^"|"$/g, ""));
  const labelCol = headers.findIndex((h) => h.toLowerCase() === "label");
  const rows = [];
  let threats = 0, confSum = 0;
  let tp = 0, tn = 0, fp = 0, fn = 0;

  for (let i = 1; i < lines.length && rows.length < maxRows; i++) {
    const cells = parseCsvLine(lines[i]);
    const feat = {};
    headers.forEach((h, j) => {
      if (j === labelCol) return;
      const n = parseFloat(cells[j]);
      feat[h] = Number.isFinite(n) ? n : 0;
    });
    const res = predictSample(feat);
    if (res.is_threat) threats++;
    confSum += res.confidence;

    let actual = null;
    if (labelCol !== -1 && cells[labelCol]) {
      const isActual = cells[labelCol].trim().toLowerCase() === "ddos";
      actual = isActual ? "DDoS" : "Normal";
      if (res.is_threat && isActual) tp++;
      else if (!res.is_threat && !isActual) tn++;
      else if (res.is_threat && !isActual) fp++;
      else fn++;
    }
    rows.push({
      row: rows.length + 1,
      prediction: res.prediction,
      actual,
      confidence: res.confidence,
      attack_signature: res.attack_signature,
      is_threat: res.is_threat,
      consensus: res.consensus,
    });
  }
  const total = rows.length;
  if (!total) throw new Error("Uploaded CSV contains no data rows.");
  return {
    total,
    benign: total - threats,
    threats,
    avg_confidence: round(confSum / total),
    threat_rate: Math.round((threats / total) * 1000) / 10,
    eval_summary: labelCol !== -1 ? {
      accuracy: round(((tp + tn) / total) * 100),
      precision: tp + fp > 0 ? round((tp / (tp + fp)) * 100) : 100,
      recall: tp + fn > 0 ? round((tp / (tp + fn)) * 100) : 100,
      confusion: [[tn, fp], [fn, tp]],
    } : null,
    rows: rows.slice(0, 100),
    all_rows: rows,
  };
}

export const REFERENCE_PRESETS = {
  normal: {
    "Flow Duration": 180000.0, "Total Fwd Packets": 12.0, "Total Backward Packets": 10.0,
    "Total Length of Fwd Packets": 4800.0, "Total Length of Bwd Packets": 6200.0,
    "Fwd Packet Length Mean": 400.0, "Bwd Packet Length Mean": 620.0, "Flow Bytes/s": 61111.0,
    "Flow Packets/s": 122.2, "Packet Length Mean": 500.0, "Packet Length Std": 110.0,
    "Packet Length Variance": 12100.0,
  },
  flash_crowd: {
    "Flow Duration": 21000.0, "Total Fwd Packets": 46.0, "Total Backward Packets": 50.0,
    "Total Length of Fwd Packets": 19320.0, "Total Length of Bwd Packets": 41000.0,
    "Fwd Packet Length Mean": 420.0, "Bwd Packet Length Mean": 820.0, "Flow Bytes/s": 2872380.0,
    "Flow Packets/s": 4571.4, "Packet Length Mean": 628.3, "Packet Length Std": 205.0,
    "Packet Length Variance": 42025.0,
  },
  http_flood: {
    "Flow Duration": 1200.0, "Total Fwd Packets": 150.0, "Total Backward Packets": 2.0,
    "Total Length of Fwd Packets": 75000.0, "Total Length of Bwd Packets": 160.0,
    "Fwd Packet Length Mean": 500.0, "Bwd Packet Length Mean": 80.0, "Flow Bytes/s": 62633333.0,
    "Flow Packets/s": 126666.0, "Packet Length Mean": 494.5, "Packet Length Std": 265.0,
    "Packet Length Variance": 70225.0,
  },
  syn_flood: {
    "Flow Duration": 450.0, "Total Fwd Packets": 120.0, "Total Backward Packets": 0.0,
    "Total Length of Fwd Packets": 7680.0, "Total Length of Bwd Packets": 0.0,
    "Fwd Packet Length Mean": 64.0, "Bwd Packet Length Mean": 0.0, "Flow Bytes/s": 17066666.0,
    "Flow Packets/s": 266666.0, "Packet Length Mean": 64.0, "Packet Length Std": 32.0,
    "Packet Length Variance": 1024.0,
  },
  udp_amp: {
    "Flow Duration": 1800.0, "Total Fwd Packets": 210.0, "Total Backward Packets": 1.0,
    "Total Length of Fwd Packets": 231000.0, "Total Length of Bwd Packets": 64.0,
    "Fwd Packet Length Mean": 1100.0, "Bwd Packet Length Mean": 64.0, "Flow Bytes/s": 128368888.0,
    "Flow Packets/s": 117222.0, "Packet Length Mean": 1095.0, "Packet Length Std": 410.0,
    "Packet Length Variance": 168100.0,
  },
  slowloris: {
    "Flow Duration": 2800000.0, "Total Fwd Packets": 38.0, "Total Backward Packets": 1.0,
    "Total Length of Fwd Packets": 3344.0, "Total Length of Bwd Packets": 52.0,
    "Fwd Packet Length Mean": 88.0, "Bwd Packet Length Mean": 52.0, "Flow Bytes/s": 1212.9,
    "Flow Packets/s": 13.9, "Packet Length Mean": 87.1, "Packet Length Std": 40.0,
    "Packet Length Variance": 1600.0,
  },
};

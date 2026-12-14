import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALL_FEATURE_NAMES,
  ATTACK_CLASSES,
  ATTACK_LABELS_DISPLAY,
  RAW_FEATURE_NAMES,
  extractFeatureVector,
  standardizeVector,
  transformLog,
} from "./features.js";
import {
  predictForestProbs,
  predictGBDTProb,
  predictKNNProb,
  predictMLPProb,
  predictSVMProb,
} from "./train.js";
import { recordInferenceTiming } from "../services/observability.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MODEL_DIR = path.join(__dirname, "model");

const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));
const round = (n, d = 2) => Math.round(n * 10 ** d) / 10 ** d;

let cachedBundle = null;
let cachedBaseline = null;
let cachedMetrics = null;

export function reloadModels() {
  cachedBundle = JSON.parse(fs.readFileSync(path.join(MODEL_DIR, "ensemble_model.json"), "utf8"));
  cachedBaseline = JSON.parse(fs.readFileSync(path.join(MODEL_DIR, "feature_baseline.json"), "utf8"));
  cachedMetrics = JSON.parse(fs.readFileSync(path.join(MODEL_DIR, "metrics.json"), "utf8"));
}

function ensureLoaded() {
  if (!cachedBundle) reloadModels();
}

export function getMetrics() {
  ensureLoaded();
  return cachedMetrics;
}

export function getBaseline() {
  ensureLoaded();
  return cachedBaseline;
}

function computeExplanations(rawMap, baseline) {
  const normal = baseline?.Normal;
  const ddos = baseline?.DDoS;
  if (!normal || !ddos) return [];

  const items = RAW_FEATURE_NAMES.map((name) => {
    const val = Number(rawMap[name] ?? 0);
    const bMean = Number(normal.mean[name] ?? 0);
    const bStd = Math.max(Number(normal.std[name] ?? 1), 1e-6);
    const dMean = Number(ddos.mean[name] ?? 0);
    const dStd = Math.max(Number(ddos.std[name] ?? 1), 1e-6);

    // Log-compressed z-score distance so huge byte-rate numbers don't drown out packet ratios
    const lv = Math.log1p(Math.max(0, val));
    const lb = Math.log1p(Math.max(0, bMean));
    const ld = Math.log1p(Math.max(0, dMean));
    const zNormal = Math.abs(val - bMean) / bStd + Math.abs(lv - lb);
    const zDdos = Math.abs(val - dMean) / dStd + Math.abs(lv - ld);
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

export function predictFlow(input) {
  const started = performance.now();
  ensureLoaded();
  const bundle = cachedBundle;
  const vec = extractFeatureVector(input);
  const xLog = transformLog(vec);
  const xStd = standardizeVector(xLog, bundle.scaler);

  const pRF = predictForestProbs(bundle.models.RF.trees, vec, 2)[1];
  const pXGB = predictGBDTProb(bundle.models.XGB, vec);
  const pKNN = predictKNNProb(bundle.models.KNN, xStd);
  const pSVM = predictSVMProb(bundle.models.SVM, xStd);
  const pMLP = predictMLPProb(bundle.models.MLP, xStd);

  const baseProbs = { RF: pRF, XGB: pXGB, KNN: pKNN, SVM: pSVM, MLP: pMLP };
  const keys = ["RF", "XGB", "KNN", "SVM", "MLP"];
  const meta = bundle.meta;
  let z = meta.bias;
  keys.forEach((k, i) => { z += meta.weights[i] * baseProbs[k]; });
  const threatProb = sigmoid(z);
  const isThreat = threatProb >= 0.5;
  const prediction = isThreat ? "DDoS" : "Normal";
  const confidence = round((isThreat ? threatProb : 1 - threatProb) * 100);
  const threatScore = round(threatProb * 100);

  // Multi-class attack vector prediction
  const vecProbs = predictForestProbs(bundle.vectorForest.trees, vec, ATTACK_CLASSES.length);
  let bestVectorIdx = 0;
  if (isThreat) {
    // Pick highest attack sub-class probability (skip index 0 "Normal")
    bestVectorIdx = 1;
    for (let c = 2; c < vecProbs.length; c++) {
      if (vecProbs[c] > vecProbs[bestVectorIdx]) bestVectorIdx = c;
    }
  }
  const attackClass = isThreat ? ATTACK_CLASSES[bestVectorIdx] : "Normal";
  const attackSignature = ATTACK_LABELS_DISPLAY[attackClass] || attackClass;

  const baseVotes = {};
  let agreeCount = 0;
  for (const k of keys) {
    const p = baseProbs[k];
    const lbl = p >= 0.5 ? "DDoS" : "Normal";
    if (lbl === prediction) agreeCount++;
    baseVotes[k] = {
      label: lbl,
      confidence: round((p >= 0.5 ? p : 1 - p) * 100),
      threat_prob: round(p * 100),
    };
  }

  const rawMap = Object.fromEntries(ALL_FEATURE_NAMES.slice(0, 12).map((n, i) => [n, vec[i]]));
  const inferenceMs = Math.round((performance.now() - started) * 100) / 100;
  recordInferenceTiming(inferenceMs);

  return {
    prediction,
    confidence,
    threat_score: threatScore,
    is_threat: isThreat,
    attack_class: attackClass,
    attack_signature: attackSignature,
    vector_probabilities: Object.fromEntries(
      ATTACK_CLASSES.map((c, i) => [c, round(vecProbs[i] * 100, 1)])
    ),
    consensus: `${agreeCount}/${keys.length}`,
    inference_ms: inferenceMs,
    base_votes: baseVotes,
    explanations: computeExplanations(rawMap, cachedBaseline),
  };
}

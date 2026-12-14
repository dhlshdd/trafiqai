import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extractFeatureVector } from "../server/ml/features.js";
import { getMetrics, predictFlow, reloadModels } from "../server/ml/predict.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CSV_PATH = path.resolve(__dirname, "../public/sample-traffic.csv");

reloadModels();

const PRESETS = {
  normal: {
    "Flow Duration": 180000, "Total Fwd Packets": 12, "Total Backward Packets": 10,
    "Total Length of Fwd Packets": 4800, "Total Length of Bwd Packets": 6200,
    "Fwd Packet Length Mean": 400, "Bwd Packet Length Mean": 620,
    "Flow Bytes/s": 61111, "Flow Packets/s": 122.2, "Packet Length Mean": 500,
    "Packet Length Std": 110, "Packet Length Variance": 12100,
  },
  flash_crowd: {
    "Flow Duration": 21000, "Total Fwd Packets": 46, "Total Backward Packets": 50,
    "Total Length of Fwd Packets": 19320, "Total Length of Bwd Packets": 41000,
    "Fwd Packet Length Mean": 420, "Bwd Packet Length Mean": 820,
    "Flow Bytes/s": 2872380, "Flow Packets/s": 4571.4, "Packet Length Mean": 628.3,
    "Packet Length Std": 205, "Packet Length Variance": 42025,
  },
  http_flood: {
    "Flow Duration": 1200, "Total Fwd Packets": 150, "Total Backward Packets": 2,
    "Total Length of Fwd Packets": 75000, "Total Length of Bwd Packets": 160,
    "Fwd Packet Length Mean": 500, "Bwd Packet Length Mean": 80,
    "Flow Bytes/s": 62633333, "Flow Packets/s": 126666, "Packet Length Mean": 494.5,
    "Packet Length Std": 265, "Packet Length Variance": 70225,
  },
  syn_flood: {
    "Flow Duration": 450, "Total Fwd Packets": 120, "Total Backward Packets": 0,
    "Total Length of Fwd Packets": 7680, "Total Length of Bwd Packets": 0,
    "Fwd Packet Length Mean": 64, "Bwd Packet Length Mean": 0,
    "Flow Bytes/s": 17066666, "Flow Packets/s": 266666, "Packet Length Mean": 64,
    "Packet Length Std": 32, "Packet Length Variance": 1024,
  },
  udp_amp: {
    "Flow Duration": 1800, "Total Fwd Packets": 210, "Total Backward Packets": 1,
    "Total Length of Fwd Packets": 231000, "Total Length of Bwd Packets": 64,
    "Fwd Packet Length Mean": 1100, "Bwd Packet Length Mean": 64,
    "Flow Bytes/s": 128368888, "Flow Packets/s": 117222, "Packet Length Mean": 1095,
    "Packet Length Std": 410, "Packet Length Variance": 168100,
  },
  slowloris: {
    "Flow Duration": 2800000, "Total Fwd Packets": 38, "Total Backward Packets": 1,
    "Total Length of Fwd Packets": 3344, "Total Length of Bwd Packets": 52,
    "Fwd Packet Length Mean": 88, "Bwd Packet Length Mean": 52,
    "Flow Bytes/s": 1212.9, "Flow Packets/s": 13.9, "Packet Length Mean": 87.1,
    "Packet Length Std": 40, "Packet Length Variance": 1600,
  },
};

test("ML metrics meet production quality thresholds", () => {
  const m = getMetrics();
  assert.ok(m.accuracy >= 97, `Expected accuracy >= 97%, got ${m.accuracy}`);
  assert.ok(m.roc_auc >= 98, `Expected ROC-AUC >= 98%, got ${m.roc_auc}`);
  assert.equal(Object.keys(m.base_model_accuracy).length, 5);
});

test("5-Model Stacking Ensemble classifies benign & multi-class DDoS presets accurately", () => {
  const normalRes = predictFlow(PRESETS.normal);
  assert.equal(normalRes.prediction, "Normal");
  assert.equal(normalRes.is_threat, false);

  const flashRes = predictFlow(PRESETS.flash_crowd);
  assert.equal(flashRes.prediction, "Normal");
  assert.equal(flashRes.is_threat, false);

  for (const [key, expectedClass] of [
    ["http_flood", "HTTP_Flood"],
    ["syn_flood", "SYN_Flood"],
    ["udp_amp", "UDP_Amplification"],
    ["slowloris", "Slowloris"],
  ]) {
    const res = predictFlow(PRESETS[key]);
    assert.equal(res.prediction, "DDoS", `${key} should predict DDoS`);
    assert.equal(res.is_threat, true);
    assert.equal(res.attack_class, expectedClass);
    assert.equal(Object.keys(res.base_votes).length, 5);
    assert.ok(res.explanations.length > 0);
  }
});

test("Independent base models produce distinct probability estimates", () => {
  const res = predictFlow(PRESETS.flash_crowd);
  const confidences = new Set(Object.values(res.base_votes).map((v) => v.confidence));
  assert.ok(confidences.size >= 2, "Base models should not return identical copied confidences");
});

test("Feature extractor computes 16 features and backfills missing derived raw fields", () => {
  const vec = extractFeatureVector({
    "Flow Duration": 100000,
    "Total Fwd Packets": 10,
    "Total Backward Packets": 10,
    "Total Length of Fwd Packets": 4000,
    "Total Length of Bwd Packets": 6000,
    "Bwd Packet Length Mean": 600,
    "Flow Bytes/s": 100000,
    "Flow Packets/s": 200,
    "Packet Length Std": 100,
    "Packet Length Variance": 10000,
  });
  assert.equal(vec.length, 16);
  assert.equal(vec[5], 400); // Fwd Packet Length Mean backfilled
  assert.equal(vec[9], 500); // Packet Length Mean backfilled
});

test("Batch evaluation on sample-traffic.csv achieves >= 98% accuracy", () => {
  const lines = fs.readFileSync(CSV_PATH, "utf8").trim().split(/\r?\n/);
  const headers = lines[0].split(",").map((h) => h.trim());
  let correct = 0;
  const n = 250;
  for (let i = 1; i <= n; i++) {
    const cells = lines[i].split(",");
    const feat = {};
    headers.forEach((h, j) => {
      if (h !== "Label") feat[h] = parseFloat(cells[j]) || 0;
    });
    const actualThreat = cells[headers.indexOf("Label")].trim().toLowerCase() === "ddos";
    const pred = predictFlow(feat);
    if (pred.is_threat === actualThreat) correct++;
  }
  const acc = (correct / n) * 100;
  assert.ok(acc >= 98, `Expected CSV accuracy >= 98%, got ${acc}%`);
});

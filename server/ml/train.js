import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALL_FEATURE_NAMES,
  ATTACK_CLASSES,
  extractFeatureVector,
  standardizeVector,
  transformLog,
} from "./features.js";
import { buildTrainingDataset, computeFeatureBaseline, makeRng } from "./dataset.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_MODEL_DIR = path.join(__dirname, "model");
const CLIENT_MODEL_DIR = path.resolve(__dirname, "../../src/ml/model");

const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));
const round = (n, d = 2) => Math.round(n * 10 ** d) / 10 ** d;

// ===================== 1. SCALER =====================
function fitScaler(logVectors) {
  const d = logVectors[0].length;
  const n = logVectors.length || 1;
  const mean = new Array(d).fill(0);
  const std = new Array(d).fill(0);
  for (const v of logVectors) {
    for (let i = 0; i < d; i++) mean[i] += v[i];
  }
  for (let i = 0; i < d; i++) mean[i] /= n;
  for (const v of logVectors) {
    for (let i = 0; i < d; i++) std[i] += (v[i] - mean[i]) ** 2;
  }
  for (let i = 0; i < d; i++) std[i] = Math.sqrt(std[i] / n) || 1;
  return { mean: mean.map((x) => round(x, 6)), std: std.map((x) => round(x, 6)) };
}

// ===================== 2. DECISION TREE & RANDOM FOREST =====================
function gini(counts, total) {
  if (!total) return 0;
  let sumSq = 0;
  for (let i = 0; i < counts.length; i++) {
    const p = counts[i] / total;
    sumSq += p * p;
  }
  return 1 - sumSq;
}

function buildClassTree(X, yIdx, indices, numClasses, featureCount, maxDepth, minLeaf, maxFeat, rng, importances, depth = 0) {
  const counts = new Array(numClasses).fill(0);
  for (const i of indices) counts[yIdx[i]]++;
  const total = indices.length;

  // Check pure or stopping condition
  let nonZero = 0;
  for (const c of counts) if (c > 0) nonZero++;
  if (depth >= maxDepth || total <= minLeaf || nonZero <= 1) {
    return { leaf: true, counts };
  }

  // Random feature subset
  const allFeats = Array.from({ length: featureCount }, (_, i) => i);
  for (let i = allFeats.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [allFeats[i], allFeats[j]] = [allFeats[j], allFeats[i]];
  }
  const candFeats = allFeats.slice(0, maxFeat);

  const parentGini = gini(counts, total);
  let bestGain = 1e-7;
  let bestF = -1;
  let bestT = 0;
  let bestLeft = null;
  let bestRight = null;

  for (const f of candFeats) {
    // Subsample up to 24 candidate thresholds using quantiles for speed & regularization
    const vals = indices.map((i) => X[i][f]).sort((a, b) => a - b);
    if (vals[0] === vals[vals.length - 1]) continue;
    const steps = Math.min(20, vals.length - 1);
    const seen = new Set();

    for (let s = 1; s <= steps; s++) {
      const pos = Math.floor((s * vals.length) / (steps + 1));
      const thresh = vals[pos];
      if (seen.has(thresh)) continue;
      seen.add(thresh);

      const leftCounts = new Array(numClasses).fill(0);
      const rightCounts = new Array(numClasses).fill(0);
      let lTot = 0;
      let rTot = 0;
      for (const idx of indices) {
        if (X[idx][f] <= thresh) { leftCounts[yIdx[idx]]++; lTot++; }
        else { rightCounts[yIdx[idx]]++; rTot++; }
      }
      if (lTot < 2 || rTot < 2) continue;

      const gain = parentGini - (lTot / total) * gini(leftCounts, lTot) - (rTot / total) * gini(rightCounts, rTot);
      if (gain > bestGain) {
        bestGain = gain;
        bestF = f;
        bestT = thresh;
      }
    }
  }

  if (bestF === -1) return { leaf: true, counts };

  importances[bestF] += bestGain * total;
  bestLeft = [];
  bestRight = [];
  for (const idx of indices) {
    if (X[idx][bestF] <= bestT) bestLeft.push(idx);
    else bestRight.push(idx);
  }

  return {
    leaf: false,
    f: bestF,
    t: round(bestT, 5),
    l: buildClassTree(X, yIdx, bestLeft, numClasses, featureCount, maxDepth, minLeaf, maxFeat, rng, importances, depth + 1),
    r: buildClassTree(X, yIdx, bestRight, numClasses, featureCount, maxDepth, minLeaf, maxFeat, rng, importances, depth + 1),
  };
}

function flattenTree(node) {
  const f = [], t = [], l = [], r = [], v = [];
  function walk(n) {
    const id = f.length;
    if (n.leaf) {
      f.push(-2); t.push(-2); l.push(-1); r.push(-1); v.push(n.counts);
    } else {
      f.push(n.f); t.push(n.t); l.push(0); r.push(0); v.push(n.counts || [0]);
      l[id] = walk(n.l);
      r[id] = walk(n.r);
    }
    return id;
  }
  walk(node);
  return { f, t, l, r, v };
}

function trainRandomForest(X, yIdx, numClasses, { nTrees = 24, maxDepth = 8, minLeaf = 5, seed = 101 } = {}) {
  const rng = makeRng(seed);
  const n = X.length;
  const d = X[0].length;
  const maxFeat = Math.max(3, Math.round(Math.sqrt(d)));
  const importances = new Array(d).fill(0);
  const trees = [];

  for (let t = 0; t < nTrees; t++) {
    const boot = new Array(n);
    for (let i = 0; i < n; i++) boot[i] = Math.floor(rng() * n);
    const root = buildClassTree(X, yIdx, boot, numClasses, d, maxDepth, minLeaf, maxFeat, rng, importances);
    trees.push(flattenTree(root));
  }
  const sumImp = importances.reduce((a, b) => a + b, 0) || 1;
  return {
    trees,
    importances: importances.map((x) => round((x / sumImp) * 100, 2)),
  };
}

export function predictForestProbs(trees, x, numClasses) {
  const probs = new Array(numClasses).fill(0);
  for (const tree of trees) {
    let idx = 0;
    while (tree.l[idx] !== -1) {
      idx = x[tree.f[idx]] <= tree.t[idx] ? tree.l[idx] : tree.r[idx];
    }
    const counts = tree.v[idx];
    const tot = counts.reduce((a, b) => a + b, 0) || 1;
    for (let c = 0; c < numClasses; c++) probs[c] += (counts[c] || 0) / tot;
  }
  const m = trees.length || 1;
  return probs.map((p) => p / m);
}

// ===================== 3. GRADIENT BOOSTED TREES (XGBoost-style) =====================
function buildRegTree(X, residuals, hessians, indices, featureCount, maxDepth, minLeaf, lambda, rng, depth = 0) {
  let G = 0, H = 0;
  for (const i of indices) { G += residuals[i]; H += hessians[i]; }
  const leafWeight = -G / (H + lambda);
  if (depth >= maxDepth || indices.length <= minLeaf * 2) {
    return { leaf: true, w: round(leafWeight, 5) };
  }

  const parentScore = (G * G) / (H + lambda);
  let bestGain = 1e-6;
  let bestF = -1;
  let bestT = 0;

  for (let f = 0; f < featureCount; f++) {
    if (rng() < 0.15) continue; // colsample_bytree ~ 0.85
    const vals = indices.map((i) => X[i][f]).sort((a, b) => a - b);
    if (vals[0] === vals[vals.length - 1]) continue;
    const steps = Math.min(16, vals.length - 1);
    const seen = new Set();
    for (let s = 1; s <= steps; s++) {
      const thresh = vals[Math.floor((s * vals.length) / (steps + 1))];
      if (seen.has(thresh)) continue;
      seen.add(thresh);

      let gl = 0, hl = 0, lCnt = 0;
      for (const i of indices) {
        if (X[i][f] <= thresh) { gl += residuals[i]; hl += hessians[i]; lCnt++; }
      }
      const rCnt = indices.length - lCnt;
      if (lCnt < minLeaf || rCnt < minLeaf) continue;
      const gr = G - gl, hr = H - hl;
      const gain = 0.5 * ((gl * gl) / (hl + lambda) + (gr * gr) / (hr + lambda) - parentScore);
      if (gain > bestGain) {
        bestGain = gain;
        bestF = f;
        bestT = thresh;
      }
    }
  }

  if (bestF === -1) return { leaf: true, w: round(leafWeight, 5) };

  const leftIdx = [], rightIdx = [];
  for (const i of indices) {
    if (X[i][bestF] <= bestT) leftIdx.push(i);
    else rightIdx.push(i);
  }
  return {
    leaf: false,
    f: bestF,
    t: round(bestT, 5),
    l: buildRegTree(X, residuals, hessians, leftIdx, featureCount, maxDepth, minLeaf, lambda, rng, depth + 1),
    r: buildRegTree(X, residuals, hessians, rightIdx, featureCount, maxDepth, minLeaf, lambda, rng, depth + 1),
  };
}

function flattenRegTree(node) {
  const f = [], t = [], l = [], r = [], w = [];
  function walk(n) {
    const id = f.length;
    if (n.leaf) {
      f.push(-2); t.push(-2); l.push(-1); r.push(-1); w.push(n.w);
    } else {
      f.push(n.f); t.push(n.t); l.push(0); r.push(0); w.push(0);
      l[id] = walk(n.l);
      r[id] = walk(n.r);
    }
    return id;
  }
  walk(node);
  return { f, t, l, r, w };
}

function evalRegTree(tree, x) {
  let idx = 0;
  while (tree.l[idx] !== -1) {
    idx = x[tree.f[idx]] <= tree.t[idx] ? tree.l[idx] : tree.r[idx];
  }
  return tree.w[idx];
}

function trainGBDT(X, y, { nEstimators = 28, lr = 0.22, maxDepth = 3, lambda = 1.5, seed = 202 } = {}) {
  const rng = makeRng(seed);
  const n = X.length;
  const d = X[0].length;
  const posCount = y.reduce((a, b) => a + b, 0);
  const baseLogit = Math.log(Math.max(posCount, 1) / Math.max(n - posCount, 1));
  const rawPred = new Array(n).fill(baseLogit);
  const trees = [];

  for (let m = 0; m < nEstimators; m++) {
    const grads = new Array(n);
    const hess = new Array(n);
    for (let i = 0; i < n; i++) {
      const p = sigmoid(rawPred[i]);
      grads[i] = p - y[i]; // gradient of log-loss
      hess[i] = Math.max(p * (1 - p), 1e-4);
    }
    // Subsample 80% rows per boosting round
    const sub = [];
    for (let i = 0; i < n; i++) if (rng() < 0.8) sub.push(i);
    const root = buildRegTree(X, grads, hess, sub, d, maxDepth, 6, lambda, rng);
    const flat = flattenRegTree(root);
    trees.push(flat);
    for (let i = 0; i < n; i++) {
      rawPred[i] += lr * evalRegTree(flat, X[i]);
    }
  }
  return { baseLogit: round(baseLogit, 5), lr, trees };
}

export function predictGBDTProb(model, x) {
  let s = model.baseLogit;
  for (const t of model.trees) s += model.lr * evalRegTree(t, x);
  return sigmoid(s);
}

// ===================== 4. CONDENSED K-NEAREST NEIGHBORS (KNN) =====================
function trainKNNPrototypes(Xstd, y, { prototypesPerClass = 75, k = 7, seed = 303 } = {}) {
  const rng = makeRng(seed);
  const protos = [];
  for (const cls of [0, 1]) {
    const pts = [];
    for (let i = 0; i < Xstd.length; i++) if (y[i] === cls) pts.push(Xstd[i]);
    if (!pts.length) continue;

    // Farthest-point / k-means++ style diverse prototype selection + 4 Lloyd refinement steps
    const chosen = [pts[Math.floor(rng() * pts.length)]];
    const target = Math.min(prototypesPerClass, pts.length);
    const minDist = new Array(pts.length).fill(Infinity);

    while (chosen.length < target) {
      const last = chosen[chosen.length - 1];
      let bestIdx = 0, bestD = -1;
      for (let i = 0; i < pts.length; i++) {
        let d2 = 0;
        for (let j = 0; j < last.length; j++) d2 += (pts[i][j] - last[j]) ** 2;
        if (d2 < minDist[i]) minDist[i] = d2;
        if (minDist[i] > bestD) { bestD = minDist[i]; bestIdx = i; }
      }
      chosen.push(pts[bestIdx]);
    }

    // 4 k-means centroid refinement steps so prototypes represent dense regions cleanly
    const dim = pts[0].length;
    let centroids = chosen.map((c) => c.slice());
    for (let iter = 0; iter < 4; iter++) {
      const sums = centroids.map(() => new Array(dim).fill(0));
      const cnts = new Array(centroids.length).fill(0);
      for (const p of pts) {
        let bestC = 0, bestD = Infinity;
        for (let c = 0; c < centroids.length; c++) {
          let d2 = 0;
          for (let j = 0; j < dim; j++) d2 += (p[j] - centroids[c][j]) ** 2;
          if (d2 < bestD) { bestD = d2; bestC = c; }
        }
        cnts[bestC]++;
        for (let j = 0; j < dim; j++) sums[bestC][j] += p[j];
      }
      for (let c = 0; c < centroids.length; c++) {
        if (cnts[c] > 0) {
          for (let j = 0; j < dim; j++) centroids[c][j] = sums[c][j] / cnts[c];
        }
      }
    }

    for (const c of centroids) {
      protos.push({ x: c.map((v) => round(v, 4)), y: cls });
    }
  }
  return { k, prototypes: protos };
}

export function predictKNNProb(knn, xStd) {
  const dists = knn.prototypes.map((p) => {
    let d2 = 0;
    for (let j = 0; j < xStd.length; j++) d2 += (xStd[j] - p.x[j]) ** 2;
    return { d: Math.sqrt(d2), y: p.y };
  });
  dists.sort((a, b) => a.d - b.d);
  const top = dists.slice(0, knn.k);
  let wPos = 0, wTot = 0;
  for (const item of top) {
    const w = 1 / (item.d + 0.15);
    wTot += w;
    if (item.y === 1) wPos += w;
  }
  return wTot > 0 ? wPos / wTot : 0.5;
}

// ===================== 5. RBF-FOURIER KERNEL SVM =====================
function projectRFF(xStd, rffW, rffB) {
  const m = rffB.length;
  const scale = Math.sqrt(2 / m);
  const z = new Array(m + xStd.length);
  for (let i = 0; i < m; i++) {
    let dot = rffB[i];
    const row = rffW[i];
    for (let j = 0; j < xStd.length; j++) dot += row[j] * xStd[j];
    z[i] = scale * Math.cos(dot);
  }
  // Concatenate standardized linear features + RBF Fourier features (hybrid kernel)
  for (let j = 0; j < xStd.length; j++) z[m + j] = xStd[j] * 0.5;
  return z;
}

function trainSVM(Xstd, y, { rffDim = 48, gamma = 0.08, epochs = 18, lr = 0.05, l2 = 0.004, seed = 404 } = {}) {
  const rng = makeRng(seed);
  const d = Xstd[0].length;
  const rffW = Array.from({ length: rffDim }, () =>
    Array.from({ length: d }, () => {
      const u1 = Math.max(rng(), 1e-9), u2 = rng();
      return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2) * Math.sqrt(2 * gamma);
    })
  );
  const rffB = Array.from({ length: rffDim }, () => rng() * 2 * Math.PI);
  const Z = Xstd.map((x) => projectRFF(x, rffW, rffB));
  const m = Z[0].length;
  const w = new Array(m).fill(0);
  let b = 0;

  const order = Array.from({ length: Z.length }, (_, i) => i);
  let step = 0;
  for (let ep = 0; ep < epochs; ep++) {
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
    for (const idx of order) {
      step++;
      const eta = lr / (1 + 0.0005 * step);
      const target = y[idx] === 1 ? 1 : -1;
      let margin = b;
      const z = Z[idx];
      for (let j = 0; j < m; j++) margin += w[j] * z[j];

      if (target * margin < 1) {
        for (let j = 0; j < m; j++) w[j] = (1 - eta * l2) * w[j] + eta * target * z[j];
        b += eta * target;
      } else {
        for (let j = 0; j < m; j++) w[j] = (1 - eta * l2) * w[j];
      }
    }
  }

  // Platt scaling calibration (fit a, c on decision scores)
  const scores = Z.map((z) => {
    let s = b;
    for (let j = 0; j < m; j++) s += w[j] * z[j];
    return s;
  });
  let pa = 2.0, pb = 0.0;
  for (let ep = 0; ep < 60; ep++) {
    let ga = 0, gb = 0;
    for (let i = 0; i < scores.length; i++) {
      const p = sigmoid(pa * scores[i] + pb);
      const err = p - y[i];
      ga += err * scores[i];
      gb += err;
    }
    pa -= (0.25 / scores.length) * ga;
    pb -= (0.25 / scores.length) * gb;
  }

  return {
    rffW: rffW.map((row) => row.map((v) => round(v, 5))),
    rffB: rffB.map((v) => round(v, 5)),
    w: w.map((v) => round(v, 5)),
    b: round(b, 5),
    plattA: round(pa, 5),
    plattB: round(pb, 5),
  };
}

export function predictSVMProb(svm, xStd) {
  const z = projectRFF(xStd, svm.rffW, svm.rffB);
  let s = svm.b;
  for (let j = 0; j < svm.w.length; j++) s += svm.w[j] * z[j];
  return sigmoid(svm.plattA * s + svm.plattB);
}

// ===================== 6. MULTI-LAYER PERCEPTRON (MLP) =====================
function trainMLP(Xstd, y, { h1 = 24, h2 = 12, epochs = 42, lr = 0.015, l2 = 1e-4, seed = 505 } = {}) {
  const rng = makeRng(seed);
  const d = Xstd[0].length;
  const heInit = (fanIn, rows, cols) =>
    Array.from({ length: rows }, () =>
      Array.from({ length: cols }, () => {
        const u1 = Math.max(rng(), 1e-9), u2 = rng();
        return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2) * Math.sqrt(2 / fanIn);
      })
    );

  const W1 = heInit(d, h1, d), b1 = new Array(h1).fill(0);
  const W2 = heInit(h1, h2, h1), b2 = new Array(h2).fill(0);
  const W3 = heInit(h2, 1, h2)[0], b3 = 0;
  let bias3 = b3;

  const order = Array.from({ length: Xstd.length }, (_, i) => i);
  const batchSize = 32;

  for (let ep = 0; ep < epochs; ep++) {
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
    const curLr = lr * (1 - 0.55 * (ep / epochs));

    for (let start = 0; start < order.length; start += batchSize) {
      const end = Math.min(order.length, start + batchSize);
      const bs = end - start;
      const gW1 = Array.from({ length: h1 }, () => new Array(d).fill(0));
      const gb1 = new Array(h1).fill(0);
      const gW2 = Array.from({ length: h2 }, () => new Array(h1).fill(0));
      const gb2 = new Array(h2).fill(0);
      const gW3 = new Array(h2).fill(0);
      let gb3 = 0;

      for (let k = start; k < end; k++) {
        const x = Xstd[order[k]];
        const target = y[order[k]];

        // Forward
        const a1 = new Array(h1);
        for (let i = 0; i < h1; i++) {
          let s = b1[i];
          for (let j = 0; j < d; j++) s += W1[i][j] * x[j];
          a1[i] = s > 0 ? s : 0.01 * s; // LeakyReLU
        }
        const a2 = new Array(h2);
        for (let i = 0; i < h2; i++) {
          let s = b2[i];
          for (let j = 0; j < h1; j++) s += W2[i][j] * a1[j];
          a2[i] = s > 0 ? s : 0.01 * s;
        }
        let z3 = bias3;
        for (let i = 0; i < h2; i++) z3 += W3[i] * a2[i];
        const pred = sigmoid(z3);

        // Backward
        const dz3 = pred - target;
        gb3 += dz3;
        const da2 = new Array(h2);
        for (let i = 0; i < h2; i++) {
          gW3[i] += dz3 * a2[i];
          da2[i] = dz3 * W3[i] * (a2[i] > 0 ? 1 : 0.01);
        }
        const da1 = new Array(h1).fill(0);
        for (let i = 0; i < h2; i++) {
          gb2[i] += da2[i];
          for (let j = 0; j < h1; j++) {
            gW2[i][j] += da2[i] * a1[j];
            da1[j] += da2[i] * W2[i][j];
          }
        }
        for (let i = 0; i < h1; i++) {
          const dz1 = da1[i] * (a1[i] > 0 ? 1 : 0.01);
          gb1[i] += dz1;
          for (let j = 0; j < d; j++) gW1[i][j] += dz1 * x[j];
        }
      }

      for (let i = 0; i < h2; i++) {
        W3[i] -= curLr * (gW3[i] / bs + l2 * W3[i]);
        b2[i] -= curLr * (gb2[i] / bs);
        for (let j = 0; j < h1; j++) W2[i][j] -= curLr * (gW2[i][j] / bs + l2 * W2[i][j]);
      }
      bias3 -= curLr * (gb3 / bs);
      for (let i = 0; i < h1; i++) {
        b1[i] -= curLr * (gb1[i] / bs);
        for (let j = 0; j < d; j++) W1[i][j] -= curLr * (gW1[i][j] / bs + l2 * W1[i][j]);
      }
    }
  }

  return {
    W1: W1.map((r) => r.map((v) => round(v, 5))),
    b1: b1.map((v) => round(v, 5)),
    W2: W2.map((r) => r.map((v) => round(v, 5))),
    b2: b2.map((v) => round(v, 5)),
    W3: W3.map((v) => round(v, 5)),
    b3: round(bias3, 5),
  };
}

export function predictMLPProb(mlp, xStd) {
  const a1 = new Array(mlp.W1.length);
  for (let i = 0; i < mlp.W1.length; i++) {
    let s = mlp.b1[i];
    const row = mlp.W1[i];
    for (let j = 0; j < xStd.length; j++) s += row[j] * xStd[j];
    a1[i] = s > 0 ? s : 0.01 * s;
  }
  const a2 = new Array(mlp.W2.length);
  for (let i = 0; i < mlp.W2.length; i++) {
    let s = mlp.b2[i];
    const row = mlp.W2[i];
    for (let j = 0; j < a1.length; j++) s += row[j] * a1[j];
    a2[i] = s > 0 ? s : 0.01 * s;
  }
  let z3 = mlp.b3;
  for (let i = 0; i < a2.length; i++) z3 += mlp.W3[i] * a2[i];
  return sigmoid(z3);
}

// ===================== 7. STACKING META-LEARNER =====================
function trainMetaLearner(oofProbs, y, { epochs = 300, lr = 0.4 } = {}) {
  const m = oofProbs[0].length;
  const w = new Array(m).fill(1 / m);
  let b = -0.5;
  const n = oofProbs.length || 1;

  for (let ep = 0; ep < epochs; ep++) {
    const gw = new Array(m).fill(0);
    let gb = 0;
    for (let i = 0; i < n; i++) {
      let z = b;
      for (let j = 0; j < m; j++) z += w[j] * oofProbs[i][j];
      const err = sigmoid(z) - y[i];
      gb += err;
      for (let j = 0; j < m; j++) gw[j] += err * oofProbs[i][j];
    }
    b -= lr * (gb / n);
    for (let j = 0; j < m; j++) {
      w[j] = Math.max(0.05, w[j] - lr * (gw[j] / n + 0.002 * w[j]));
    }
  }
  return { weights: w.map((v) => round(v, 5)), bias: round(b, 5) };
}

// ===================== 8. METRICS & ROC-AUC =====================
function evaluateBinary(probs, y) {
  let tp = 0, tn = 0, fp = 0, fn = 0;
  for (let i = 0; i < y.length; i++) {
    const pred = probs[i] >= 0.5 ? 1 : 0;
    if (pred === 1 && y[i] === 1) tp++;
    else if (pred === 0 && y[i] === 0) tn++;
    else if (pred === 1 && y[i] === 0) fp++;
    else fn++;
  }
  const acc = (tp + tn) / (y.length || 1);
  const prec = tp + fp > 0 ? tp / (tp + fp) : 0;
  const rec = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = prec + rec > 0 ? (2 * prec * rec) / (prec + rec) : 0;

  // Exact ROC-AUC + 11-point curve
  const paired = probs.map((p, i) => ({ p, y: y[i] })).sort((a, b) => b.p - a.p);
  const totalPos = y.filter((v) => v === 1).length || 1;
  const totalNeg = y.length - totalPos || 1;
  let curTp = 0, curFp = 0;
  let auc = 0, prevFpr = 0, prevTpr = 0;
  const curve = [{ fpr: 0, tpr: 0 }];
  for (let i = 0; i < paired.length; i++) {
    if (paired[i].y === 1) curTp++;
    else curFp++;
    const fpr = curFp / totalNeg;
    const tpr = curTp / totalPos;
    auc += ((fpr - prevFpr) * (tpr + prevTpr)) / 2;
    prevFpr = fpr;
    prevTpr = tpr;
    if (i % Math.max(1, Math.floor(paired.length / 12)) === 0) {
      curve.push({ fpr: round(fpr, 4), tpr: round(tpr, 4) });
    }
  }
  curve.push({ fpr: 1, tpr: 1 });

  return {
    accuracy: round(acc * 100, 2),
    precision: round(prec * 100, 2),
    recall: round(rec * 100, 2),
    f1_score: round(f1 * 100, 2),
    roc_auc: round(auc * 100, 2),
    confusion_matrix: [[tn, fp], [fn, tp]],
    roc_curve: curve,
  };
}

// ===================== 9. MAIN TRAINING PIPELINE =====================
export function trainAllModels({ feedbackRows = [], nTrees = 24, mlpEpochs = 42, gbdtTrees = 28, seed = 20261213 } = {}) {
  const startedAt = Date.now();
  const records = buildTrainingDataset({ feedbackRows, seed });
  const splitIdx = Math.floor(records.length * 0.8);
  const trainRecs = records.slice(0, splitIdx);
  const testRecs = records.slice(splitIdx);

  const prep = (recs) => ({
    Xraw: recs.map((r) => r.features),
    Xlog: recs.map((r) => transformLog(r.features)),
    y: recs.map((r) => r.y),
    vIdx: recs.map((r) => Math.max(0, ATTACK_CLASSES.indexOf(r.vectorClass))),
  });

  const tr = prep(trainRecs);
  const te = prep(testRecs);

  const scaler = fitScaler(tr.Xlog);
  const trStd = tr.Xlog.map((v) => standardizeVector(v, scaler));
  const teStd = te.Xlog.map((v) => standardizeVector(v, scaler));

  // 3-Fold Out-of-Fold predictions on train set to train the Stacking Meta-Learner without leakage
  const folds = 3;
  const oofProbs = Array.from({ length: trainRecs.length }, () => [0, 0, 0, 0, 0]);
  const cvScores = [];

  for (let fold = 0; fold < folds; fold++) {
    const fTrain = [], fVal = [];
    for (let i = 0; i < trainRecs.length; i++) {
      if (i % folds === fold) fVal.push(i);
      else fTrain.push(i);
    }
    const fXraw = fTrain.map((i) => tr.Xraw[i]);
    const fXstd = fTrain.map((i) => trStd[i]);
    const fY = fTrain.map((i) => tr.y[i]);

    const rfF = trainRandomForest(fXraw, fY, 2, { nTrees: Math.max(12, Math.floor(nTrees * 0.65)), maxDepth: 8, seed: seed + fold });
    const gbF = trainGBDT(fXraw, fY, { nEstimators: Math.max(14, Math.floor(gbdtTrees * 0.7)), seed: seed + 10 + fold });
    const knnF = trainKNNPrototypes(fXstd, fY, { prototypesPerClass: 55, k: 7, seed: seed + 20 + fold });
    const svmF = trainSVM(fXstd, fY, { epochs: 14, seed: seed + 30 + fold });
    const mlpF = trainMLP(fXstd, fY, { epochs: Math.max(24, Math.floor(mlpEpochs * 0.7)), seed: seed + 40 + fold });

    const valPreds = [];
    for (const vi of fVal) {
      const pRF = predictForestProbs(rfF.trees, tr.Xraw[vi], 2)[1];
      const pXGB = predictGBDTProb(gbF, tr.Xraw[vi]);
      const pKNN = predictKNNProb(knnF, trStd[vi]);
      const pSVM = predictSVMProb(svmF, trStd[vi]);
      const pMLP = predictMLPProb(mlpF, trStd[vi]);
      oofProbs[vi] = [pRF, pXGB, pKNN, pSVM, pMLP];
      valPreds.push((pRF + pXGB + pKNN + pSVM + pMLP) / 5);
    }
    const foldEval = evaluateBinary(valPreds, fVal.map((i) => tr.y[i]));
    cvScores.push(foldEval.accuracy);
  }

  const meta = trainMetaLearner(oofProbs, tr.y);

  // Fit final 5 Level-0 models on full training split
  const rf = trainRandomForest(tr.Xraw, tr.y, 2, { nTrees, maxDepth: 8, seed: seed + 100 });
  const xgb = trainGBDT(tr.Xraw, tr.y, { nEstimators: gbdtTrees, seed: seed + 200 });
  const knn = trainKNNPrototypes(trStd, tr.y, { prototypesPerClass: 75, k: 7, seed: seed + 300 });
  const svm = trainSVM(trStd, tr.y, { epochs: 20, seed: seed + 400 });
  const mlp = trainMLP(trStd, tr.y, { epochs: mlpEpochs, seed: seed + 500 });

  // Fit Multi-Class Attack Vector Forest (6 classes)
  const vectorForest = trainRandomForest(tr.Xraw, tr.vIdx, ATTACK_CLASSES.length, {
    nTrees: Math.max(18, nTrees - 4),
    maxDepth: 9,
    seed: seed + 600,
  });

  // Evaluate all models independently on held-out test set
  const baseKeys = ["RF", "XGB", "KNN", "SVM", "MLP"];
  const testBaseProbs = { RF: [], XGB: [], KNN: [], SVM: [], MLP: [] };
  const testEnsembleProbs = [];
  const vectorConfusion = {};

  for (let i = 0; i < testRecs.length; i++) {
    const pRF = predictForestProbs(rf.trees, te.Xraw[i], 2)[1];
    const pXGB = predictGBDTProb(xgb, te.Xraw[i]);
    const pKNN = predictKNNProb(knn, teStd[i]);
    const pSVM = predictSVMProb(svm, teStd[i]);
    const pMLP = predictMLPProb(mlp, teStd[i]);

    testBaseProbs.RF.push(pRF);
    testBaseProbs.XGB.push(pXGB);
    testBaseProbs.KNN.push(pKNN);
    testBaseProbs.SVM.push(pSVM);
    testBaseProbs.MLP.push(pMLP);

    const z = meta.bias +
      meta.weights[0] * pRF +
      meta.weights[1] * pXGB +
      meta.weights[2] * pKNN +
      meta.weights[3] * pSVM +
      meta.weights[4] * pMLP;
    testEnsembleProbs.push(sigmoid(z));

    // Multi-class evaluation
    const vProbs = predictForestProbs(vectorForest.trees, te.Xraw[i], ATTACK_CLASSES.length);
    let bestV = 0;
    for (let c = 1; c < vProbs.length; c++) if (vProbs[c] > vProbs[bestV]) bestV = c;
    const actualName = ATTACK_CLASSES[te.vIdx[i]];
    const predName = ATTACK_CLASSES[bestV];
    vectorConfusion[actualName] ||= { total: 0, correct: 0 };
    vectorConfusion[actualName].total++;
    if (actualName === predName) vectorConfusion[actualName].correct++;
  }

  const ensEval = evaluateBinary(testEnsembleProbs, te.y);
  const baseAcc = {};
  const baseDetails = {};
  for (const k of baseKeys) {
    const ev = evaluateBinary(testBaseProbs[k], te.y);
    baseAcc[k] = ev.accuracy;
    baseDetails[k] = { accuracy: ev.accuracy, f1_score: ev.f1_score, roc_auc: ev.roc_auc };
  }

  const classDistribution = {};
  for (const r of records) {
    const lbl = r.y === 1 ? "DDoS" : "Normal";
    classDistribution[lbl] = (classDistribution[lbl] || 0) + 1;
  }
  const vectorDistribution = {};
  for (const r of records) {
    vectorDistribution[r.vectorClass] = (vectorDistribution[r.vectorClass] || 0) + 1;
  }

  const featureImportances = ALL_FEATURE_NAMES.map((name, idx) => ({
    feature: name,
    importance: rf.importances[idx],
  })).sort((a, b) => b.importance - a.importance);

  const cvMean = round(cvScores.reduce((a, b) => a + b, 0) / cvScores.length, 2);
  const cvStd = round(Math.sqrt(cvScores.reduce((a, b) => a + (b - cvMean) ** 2, 0) / cvScores.length), 2);

  const metrics = {
    trained_at: new Date().toISOString(),
    training_ms: Date.now() - startedAt,
    dataset_rows: records.length,
    train_rows: trainRecs.length,
    test_rows: testRecs.length,
    feedback_rows: feedbackRows.length,
    classes: ["Normal", "DDoS"],
    attack_classes: ATTACK_CLASSES,
    class_distribution: classDistribution,
    vector_distribution: vectorDistribution,
    features: ALL_FEATURE_NAMES,
    raw_features: ALL_FEATURE_NAMES.slice(0, 12),
    accuracy: ensEval.accuracy,
    precision: ensEval.precision,
    recall: ensEval.recall,
    f1_score: ensEval.f1_score,
    roc_auc: ensEval.roc_auc,
    confusion_matrix: ensEval.confusion_matrix,
    roc_curve: ensEval.roc_curve,
    cv_folds: folds,
    cv_accuracy_mean: cvMean,
    cv_accuracy_std: cvStd,
    base_model_accuracy: baseAcc,
    base_model_details: baseDetails,
    meta_weights: Object.fromEntries(baseKeys.map((k, i) => [k, meta.weights[i]])),
    vector_accuracy: Object.fromEntries(
      Object.entries(vectorConfusion).map(([k, v]) => [k, round((v.correct / Math.max(v.total, 1)) * 100, 1)])
    ),
    feature_importances: featureImportances,
  };

  const baseline = computeFeatureBaseline(records);

  const ensembleBundle = {
    version: "2.0.0",
    trained_at: metrics.trained_at,
    features: ALL_FEATURE_NAMES,
    classes: ["Normal", "DDoS"],
    attack_classes: ATTACK_CLASSES,
    scaler,
    models: {
      RF: { trees: rf.trees },
      XGB: xgb,
      KNN: knn,
      SVM: svm,
      MLP: mlp,
    },
    meta,
    vectorForest: { trees: vectorForest.trees },
    base_model_accuracy: baseAcc,
  };

  // Persist to both server/ml/model and src/ml/model for backend + offline parity
  for (const dir of [SERVER_MODEL_DIR, CLIENT_MODEL_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "ensemble_model.json"), JSON.stringify(ensembleBundle));
    fs.writeFileSync(path.join(dir, "metrics.json"), JSON.stringify(metrics, null, 2));
    fs.writeFileSync(path.join(dir, "feature_baseline.json"), JSON.stringify(baseline, null, 2));
  }

  return { metrics, baseline, ensembleBundle };
}

// Allow CLI execution: `node server/ml/train.js`
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { metrics } = trainAllModels();
  console.log("trafiQ Ai Ensemble Trained Successfully:");
  console.log(`  Dataset: ${metrics.dataset_rows} rows (Train: ${metrics.train_rows}, Test: ${metrics.test_rows}) in ${metrics.training_ms}ms`);
  console.log(`  Stacking Accuracy: ${metrics.accuracy}% | Precision: ${metrics.precision}% | Recall: ${metrics.recall}% | F1: ${metrics.f1_score}% | ROC-AUC: ${metrics.roc_auc}%`);
  console.log(`  ${metrics.cv_folds}-Fold CV: ${metrics.cv_accuracy_mean}% ± ${metrics.cv_accuracy_std}%`);
  console.log(`  Base Models:`, metrics.base_model_accuracy);
  console.log(`  Confusion Matrix (Normal vs DDoS):`, metrics.confusion_matrix);
  console.log(`  Multi-Class Vector Accuracy:`, metrics.vector_accuracy);
}

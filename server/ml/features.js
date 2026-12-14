// Shared 12 raw CIC-DDoS flow features + 4 engineered domain features.
// Used identically by training, backend inference, and browser inference.

export const RAW_FEATURE_NAMES = [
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

export const ENGINEERED_FEATURE_NAMES = [
  "Fwd/Bwd Packet Ratio",
  "Fwd/Bwd Byte Ratio",
  "Traffic Asymmetry Index",
  "Avg Bytes Per Packet",
];

export const ALL_FEATURE_NAMES = [...RAW_FEATURE_NAMES, ...ENGINEERED_FEATURE_NAMES];

export const ATTACK_CLASSES = [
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

/**
 * Extract the 12 raw numeric features (filling missing Packet Length Mean / Fwd Mean sensibly if omitted)
 * and compute the 4 derived domain features.
 */
export function extractFeatureVector(input) {
  const get = (name) => {
    const val = Array.isArray(input) ? input[RAW_FEATURE_NAMES.indexOf(name)] : input?.[name];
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

  // Backfill derived raw fields if caller supplied only the 10-feature subset
  if (fwdMean === 0 && fwdPkts > 0 && fwdBytes > 0) {
    fwdMean = fwdBytes / fwdPkts;
  }
  if (pktMean === 0 && fwdPkts + bwdPkts > 0 && fwdBytes + bwdBytes > 0) {
    pktMean = (fwdBytes + bwdBytes) / (fwdPkts + bwdPkts);
  }
  if (flowDuration === 0 && flowPktsS > 0 && fwdPkts + bwdPkts > 0) {
    flowDuration = ((fwdPkts + bwdPkts) / flowPktsS) * 1e6;
  }

  const totalPkts = Math.max(fwdPkts + bwdPkts, 1);
  const totalBytes = fwdBytes + bwdBytes;
  const fwdBwdPktRatio = (fwdPkts + 1) / (bwdPkts + 1);
  const fwdBwdByteRatio = (fwdBytes + 1) / (bwdBytes + 1);
  const asymmetry = (fwdPkts - bwdPkts) / totalPkts; // [-1, 1] -> shifted in transform
  const avgBytesPerPkt = totalBytes / totalPkts;

  return [
    flowDuration,
    fwdPkts,
    bwdPkts,
    fwdBytes,
    bwdBytes,
    fwdMean,
    bwdMean,
    flowBytesS,
    flowPktsS,
    pktMean,
    pktStd,
    pktVar,
    fwdBwdPktRatio,
    fwdBwdByteRatio,
    asymmetry,
    avgBytesPerPkt,
  ];
}

// Indices that span orders of magnitude and benefit from log1p scaling
const LOG_INDICES = new Set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15]);

export function transformLog(vec) {
  return vec.map((v, i) => (LOG_INDICES.has(i) ? Math.log1p(Math.max(0, v)) : v));
}

export function standardizeVector(logVec, scaler) {
  const out = new Array(logVec.length);
  for (let i = 0; i < logVec.length; i++) {
    const std = scaler.std[i] > 1e-6 ? scaler.std[i] : 1;
    out[i] = (logVec[i] - scaler.mean[i]) / std;
  }
  return out;
}

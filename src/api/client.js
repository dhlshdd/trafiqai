const TOKEN_KEY = "trafiq_jwt_v2";

export function getStoredToken() {
  try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}

export function setStoredToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* ignore */ }
}

async function request(method, path, body) {
  const token = getStoredToken();
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export const api = {
  get: (path) => request("GET", path),
  post: (path, body) => request("POST", path, body),
  put: (path, body) => request("PUT", path, body),
  patch: (path, body) => request("PATCH", path, body),
  del: (path) => request("DELETE", path),
};

export function connectSseStream(token, handlers) {
  if (!token || typeof EventSource === "undefined") return () => {};
  const es = new EventSource(`/api/stream?token=${encodeURIComponent(token)}`);
  if (handlers.onFlow) es.addEventListener("flow_event", (e) => handlers.onFlow(JSON.parse(e.data)));
  if (handlers.onIncident) es.addEventListener("incident_alert", (e) => handlers.onIncident(JSON.parse(e.data)));
  if (handlers.onError) es.onerror = handlers.onError;
  return () => es.close();
}

const TOKEN_KEY = "trafiq_jwt_v2";
const USER_KEY = "trafiq_user_v1";
export const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");

export function apiUrl(path) {
  return `${API_BASE}${path}`;
}

export function getStoredToken() {
  try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}

export function setStoredToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* ignore */ }
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

export function setStoredUser(user) {
  try {
    if (user) localStorage.setItem(USER_KEY, JSON.stringify(user));
    else localStorage.removeItem(USER_KEY);
  } catch { /* ignore */ }
}

export function clearStoredSession() {
  setStoredToken("");
  setStoredUser(null);
}

async function request(method, path, body) {
  const token = getStoredToken();
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(apiUrl(path), {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let data = {};
  let parsedJson = false;
  try {
    data = text ? JSON.parse(text) : {};
    parsedJson = true;
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    let message = data.error || `Request failed (${res.status})`;
    if (!parsedJson && res.status === 404) {
      message = "Backend API endpoint not found (404). Vercel static hosting does not run the Node.js + SQLite server — deploy the backend (Render/Railway/Docker) and set VITE_API_URL, or host the full-stack Docker app on Render.";
    }
    const err = new Error(message);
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
  const es = new EventSource(apiUrl(`/api/stream?token=${encodeURIComponent(token)}`));
  if (handlers.onFlow) es.addEventListener("flow_event", (e) => handlers.onFlow(JSON.parse(e.data)));
  if (handlers.onIncident) es.addEventListener("incident_alert", (e) => handlers.onIncident(JSON.parse(e.data)));
  if (handlers.onError) es.onerror = handlers.onError;
  return () => es.close();
}

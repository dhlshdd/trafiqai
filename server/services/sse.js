// Real-time Server-Sent Events (SSE) hub for live edge telemetry & incident alerts.
const clients = new Set();

export function addSseClient(res, user) {
  const client = { res, user };
  clients.add(client);
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
  return () => clients.delete(client);
}

export function broadcastEvent(event, payload, targetOwnerId = null) {
  if (!clients.size) return;
  const line = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const c of clients) {
    if (targetOwnerId !== null && !c.user?.isStaff && c.user?.id !== targetOwnerId) continue;
    try {
      c.res.write(line);
    } catch {
      clients.delete(c);
    }
  }
}

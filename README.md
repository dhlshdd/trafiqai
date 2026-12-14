# trafiQ Ai — AI Network Security, WAF & DDoS Mitigation Platform

**trafiQ Ai** is a full-stack **React 18 + Node.js/SQLite** network security, Web Application Firewall (WAF), incident response, and AI DDoS mitigation platform powered by a **5-Model Stacking Ensemble** (Random Forest, Gradient Boosted Trees, KNN, RBF-SVM, MLP Neural Network) and a **6-Class Attack Vector Classifier**.

## Key Features
- **5-Model Stacking Ensemble + Multi-Class AI**: Real independent Level-0 models (`RF`, `XGB`, `KNN`, `SVM`, `MLP`) stacked under a Logistic Meta-Learner, Explainable AI (XAI) feature attribution, Active Learning feedback, and model version history with 1-click rollback.
- **Live Edge Telemetry & 3D Threat Radar**: Real-time Server-Sent Events (`/api/stream`), live traffic/threat waveforms, and an interactive 3D globe rendering live attack origin arcs.
- **3-Method Domain Verification & Health Probes**: Server-side verification via DNS TXT (`_trafiq-verify.<domain>`), HTML `<meta>` tag, or `/.well-known/trafiq-verification.txt`, plus live HTTP latency probes.
- **Signed Edge Beacons & WAF Engine**: Embeddable `/api/beacon.js` script with HMAC signatures & per-device IDs, IPv4/CIDR WAF rules, rate limiting, auto-mitigation with TTL, and optional **Cloudflare Edge Firewall API Sync**.
- **Incident Response & Reliable Alerting**: Automatic incident clustering, Under Attack playbooks, Markdown post-mortem exports, and durable SMTP + Webhook retry queue.
- **Production Operations**: Built-in SQLite WAL database, automated `VACUUM INTO` hot backups, retention cleanup, server/AI latency & drift observability, and Docker + CI support.

---

## Local Setup & Development

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
npm install
cp .env.example .env
npm run dev
```
- Frontend (Vite): `http://localhost:5173`
- Backend API (Node.js + SQLite): `http://localhost:4000`
- First visit to `/login` opens the one-time **Initialize Platform Admin** wizard (unless `TRAFIQ_ADMIN_USER` / `TRAFIQ_ADMIN_PASSWORD` are set in `.env`).

### Scripts
```bash
npm run dev      # Run Node.js backend + Vite React frontend concurrently
npm test         # Run ML, security, and end-to-end API tests (node --test)
npm run train    # Re-train & export the 5-Model Stacking Ensemble
npm run build    # Build production frontend bundle into dist/
npm start        # Serve production dist/ + backend API on port 4000
```

---

## Production Deployment

### 1. Docker (Recommended for VPS / Railway / Render)
```bash
cp .env.example .env
docker compose up -d --build
```
Mount `/app/server/data` to a persistent volume so `trafiq.db`, `.jwt_secret`, and automated backups survive restarts.

### 2. Environment Variables (`.env.example`)
- `PORT`: Server port (default `4000`)
- `FORCE_HTTPS`: Set `true` behind a TLS reverse proxy to redirect HTTP → HTTPS
- `TRAFIQ_JWT_SECRET`: High-entropy signing key (auto-generated in `server/data/.jwt_secret` if omitted)
- `TRAFIQ_ALLOWED_ORIGINS`: Comma-separated allowed origins for console CORS
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`: Optional SMTP alert email delivery
- `TRAFIQ_LOG_RETENTION_DAYS`, `TRAFIQ_AUDIT_RETENTION_DAYS`, `TRAFIQ_BACKUP_RETENTION_COUNT`: Automated maintenance policy

### 3. Nginx Reverse Proxy (HTTPS + SSE Support)
Disable proxy buffering on `/api/stream` so Server-Sent Events deliver immediately:
```nginx
server {
    server_name security.yourdomain.com;

    location /api/stream {
        proxy_pass http://127.0.0.1:4000;
        proxy_http_version 1.1;
        proxy_set_header Connection '';
        proxy_buffering off;
        proxy_cache off;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        proxy_pass http://127.0.0.1:4000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

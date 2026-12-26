# PostgreSQL Persistence Guide (trafiQ AI)

## Current state

The backend (`server/db/database.js`) supports **both**:

1. **PostgreSQL (`pg`)** automatically whenever `DATABASE_URL` is set in environment variables (recommended for production/cloud hosting such as Render Free, Railway, Neon, or Supabase so your admin account, users, zones, WAF rules, and logs persist permanently across container restarts and Git pushes).
2. **Local SQLite (`node:sqlite` WAL)** automatically when `DATABASE_URL` is omitted (used for local development and automated tests).

All schema migrations (versions 1–5) run automatically on server startup for whichever database backend is active.

## Optional: Copying existing local SQLite data to PostgreSQL

If you already have data in a local SQLite snapshot and want to import it into a fresh empty PostgreSQL database:

1. Provision an empty PostgreSQL database (for example on Neon, Supabase, or Render PostgreSQL) and copy its `DATABASE_URL`.
2. Ensure dependencies are installed (`npm install`).
3. Run `DATABASE_URL="postgresql://..." node scripts/migrate-sqlite-to-postgres.js /path/to/trafiq.db`.
4. Set `DATABASE_URL` and `TRAFIQ_JWT_SECRET` in your backend hosting environment variables and redeploy.

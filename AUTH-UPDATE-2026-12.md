# trafiQ AI authentication update (2026-12)

## Included changes
- Removed Google sign-in UI, client-side Google credential flow, backend Google OAuth endpoint, and the `google-auth-library` dependency.
- Kept username/password registration and login.
- Kept the one-time first-admin setup endpoint. It creates an administrator only while no administrator exists; ordinary public registration always creates a non-admin account.
- Kept the existing 30-day signed-token session and browser localStorage persistence. `/api/auth/me` renews a valid token when the app is reopened; transient API/network errors do not erase a saved login.
- Kept the existing SQLite application database and all monitoring/API modules. No database reset or schema/data deletion was performed.

## Important hosting limitation
This update does NOT migrate application data to Firebase. The current application still reads/writes SQLite (`server/data/trafiq.db`). The repository contains a Firebase Firestore config stub, but the current application data layer does not use it. Do not assume Firebase Realtime Database is active.

For SQLite accounts and traffic data to survive Render restarts/redeployments, the Render service needs a persistent disk mounted at `/app/server/data`, with `TRAFIQ_DATA_DIR=/app/server/data`. The included `render.yaml` describes that disk configuration; Render disk availability depends on the selected plan. If the running service has no persistent disk, this ZIP alone cannot guarantee data persistence on Render Free.

Keep the existing live database and the current `TRAFIQ_JWT_SECRET`. Do not reset the database, delete a disk, or change the data directory during deployment. Back up the live database before any infrastructure change.

## Build/test notes
- `npm test`: 11/11 tests passed in the preparation environment.
- `node --check server/index.js`: passed.
- `node --check server/db/database.js`: passed.
- A full Vite production build could not be verified in this environment because the supplied `node_modules` were copied from Windows and contain Windows native optional packages, while this build environment is Linux. The archive intentionally excludes `node_modules`; run `npm ci` on the target machine/CI before `npm run build`.

## Deployment
1. Back up the live Render SQLite database first. Do not use Admin Reset.
2. Confirm Render's persistent disk is mounted at `/app/server/data` and `TRAFIQ_DATA_DIR` matches it. Preserve the current `TRAFIQ_JWT_SECRET`.
3. Replace source in the existing GitHub project with this project folder, commit `package.json` and `package-lock.json`, then let Render/Vercel deploy.
4. Verify `/api/health`, existing admin login, normal login, registration (new account must not be admin), browser restart session restore, and traffic monitoring.

This is an authentication simplification on the existing SQLite architecture, not a Firebase data migration.

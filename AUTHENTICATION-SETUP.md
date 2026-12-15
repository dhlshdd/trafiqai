# trafiQ AI — authentication/session repair patch

This patch is based on the uploaded `trafiq-react-project(2).zip` source. It changes only the files listed below; it does not replace the rest of your project.

## Files changed

- `src/api/client.js` — persistent cached user helper functions.
- `src/store/AppContext.jsx` — do not erase a valid saved login on temporary API/network errors; clear only on HTTP 401; restore cached user while Render is waking up; refresh session token.
- `src/pages/Auth.jsx` — Google sign-in button on Login and Register.
- `src/components/Layout.jsx` and `src/styles/cloudflare-theme.css` — restore saved light/dark preference and improve light-mode contrast.
- `server/index.js` — verify Google ID tokens on the server; safely link verified Google email to an existing account; new Google accounts are ordinary users, never admins.
- `server/db/database.js` — additive SQLite migration for Google identity linking; existing users and admin roles are preserved.
- `server/utils/auth.js` — 30-day JWT lifetime; `/api/auth/me` rotates the token on session checks.
- `package.json`, `render.yaml`, `.env.example` — dependency and deployment configuration.

## Important session behaviour

- Login state is retained in browser `localStorage`; a normal refresh or browser restart does not log the user out.
- A temporary Render cold start, network failure, or 5xx response does not delete the saved token or cached user.
- A confirmed HTTP 401 (expired, invalid, or revoked token) clears the local session.
- Tokens last 30 days and are renewed when the app starts and every 12 hours while it remains open. This is persistent sign-in, not an infinite session.
- Google sign-in links an existing account only when Google returns a verified matching email. Existing `isStaff` admin privileges remain unchanged. A newly created Google account receives `isStaff = 0`.

## Google OAuth setup (required)

1. Open Google Cloud Console: https://console.cloud.google.com/apis/credentials
2. Create a project if necessary, then create an **OAuth client ID** of type **Web application**.
3. Add these Authorized JavaScript origins:
   - `https://trafiqai-five.vercel.app`
   - `http://localhost:5173` (local Vite testing)
4. Copy the Client ID. Do not put a client secret in React or Vercel.
5. In **Render → your trafiQ backend service → Environment**, set `GOOGLE_CLIENT_ID` to that Client ID.
6. In **Vercel → trafiQ project → Settings → Environment Variables**, set `VITE_GOOGLE_CLIENT_ID` to the same Client ID for Production and Preview as needed.
7. Keep `VITE_API_URL` pointing to your actual Render backend URL. Redeploy Vercel after changing frontend environment variables and redeploy Render after changing backend variables.

Google sign-in remains hidden until `VITE_GOOGLE_CLIENT_ID` is configured. The backend rejects Google credentials unless `GOOGLE_CLIENT_ID` is configured and the token audience and verified email pass server-side verification.

## Critical Render persistence check (fixes the recurring admin setup issue)

The source uses SQLite at `server/data/trafiq.db` by default. The supplied Render blueprint mounts a persistent disk at `/app/server/data` and sets `TRAFIQ_DATA_DIR=/app/server/data`.

In the actual Render service dashboard, verify:

- A persistent disk is attached to this exact backend service.
- Its mount path is exactly `/app/server/data`.
- `TRAFIQ_DATA_DIR` is exactly `/app/server/data`.
- `TRAFIQ_JWT_SECRET` exists and does not change between deployments. Keep the existing value; do not regenerate it while users are logged in.
- Do not deploy the SQLite database on an ephemeral filesystem. If the persistent disk is absent, the app can start with an empty database after a deploy/restart, which is why it can show the first-admin setup again.

**Back up the existing SQLite database before changing Render disks, mount paths, or data-directory variables.** Never delete the disk or database as a troubleshooting step.

## Apply the patch

1. Extract this patch into a temporary folder.
2. Copy the included folders/files into the root of your existing `trafiq-react` folder and allow the listed files to be replaced. Do not replace the whole project with this patch folder.
3. Open a terminal in the `trafiq-react` project root and run:

   ```powershell
   npm install
   npm run build
   ```

   `npm install` installs `google-auth-library` and updates `package-lock.json`. Commit both `package.json` and the updated `package-lock.json`.
4. Test locally with `npm run dev` (and your existing backend environment). Configure both Google client ID variables locally before testing Google sign-in.
5. Push the updated source to the same GitHub branch connected to Vercel/Render.
6. Confirm Render finishes deploying and `/api/health` returns healthy; then confirm Vercel finishes the frontend deployment.

## Before production testing

- Keep a backup of `server/data/trafiq.db`.
- Do not use the Admin Reset feature; it intentionally deletes users and can trigger first-admin setup.
- Test first with an existing ordinary account, then the existing administrator account whose email exactly matches the Google account. Confirm the administrator remains an administrator.
- Test a browser refresh and a full browser close/reopen. Test Render cold starts only after confirming the persistent disk and stable JWT secret.

## Validation note

Server JavaScript syntax and the SQLite migration are checked with Node 22. The Google OAuth flow still requires your real Google Client ID and a live Render deployment to complete end-to-end verification.

# PostgreSQL migration preparation (trafiQ AI)

## Current state

The application backend still uses synchronous `node:sqlite` (`DatabaseSync`) throughout `server/index.js` and service modules. `pg` is an asynchronous driver. Setting `DATABASE_URL` on Render does **not** switch the application to PostgreSQL. Do not deploy this preparation as if it were a completed application migration.

## Prepared utility

`scripts/migrate-sqlite-to-postgres.js` is a one-time, non-destructive data-copy utility. It:

- reads the SQLite database in read-only mode;
- inspects actual SQLite tables and columns;
- creates corresponding PostgreSQL tables, primary keys, foreign keys and unique indexes;
- copies rows in batches and restores identity sequences;
- refuses to run if the PostgreSQL database already contains any of the application's table names;
- never deletes or modifies the SQLite source.

It requires the `pg` npm package and a fresh, empty PostgreSQL database. The script has syntax validation only in this preparation environment; it has **not** been run against a real PostgreSQL server.

## Run only after the application is migrated and a verified backup exists

1. Take and download a fresh snapshot of the live Render SQLite database after confirming the current admin account is present.
2. Keep the existing Render deployment and SQLite database untouched.
3. Provision an empty PostgreSQL database and store its connection string as `DATABASE_URL` in a secure environment variable. Never commit it.
4. Install dependencies (`npm install`). Ensure `pg` is installed.
5. Run `node scripts/migrate-sqlite-to-postgres.js /path/to/verified-live-snapshot.db` with `DATABASE_URL` set in the environment.
6. Compare every table's SQLite and PostgreSQL row counts from the JSON report.
7. Only after the full backend has been converted to async PostgreSQL queries and integration tests pass should Render be switched to PostgreSQL.

## Not yet completed

- The backend's synchronous SQLite query calls have not been converted to asynchronous PostgreSQL calls.
- No live Render data has been copied.
- No PostgreSQL server integration test has been run.
- No deployment or database cutover has been performed.

This is deliberate: the production database must not be reset or overwritten, and the existing admin account must be preserved.

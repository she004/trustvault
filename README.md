# TrustVault

Share confidential documents with specific people, take access back at once, and see who did what
in a log that shows if it has been altered.

**Stack:** Node 22, Express 5, PostgreSQL, server-rendered EJS (no client-side JavaScript).

## How it works

| Piece | File |
|---|---|
| The single access decision | `src/access.js` |
| Upload, share, revoke, view, download, delete | `src/routes/documents.js` |
| Hash-chained audit log | `src/audit.js` |
| Watermarked previews in a sandboxed child process | `src/preview.js`, `src/preview-worker.js` |
| Passwords, sessions, CSRF | `src/passwords.js`, `src/sessions.js`, `src/security.js` |
| Schema | `migrations/001_init.sql` |

| Role | View | Download | Share, revoke, delete, history |
|---|---|---|---|
| Owner | yes | yes | yes |
| Shared: download | yes | yes | no |
| Shared: view | yes, watermarked images | no | no |
| Admin | no | no | yes |
| Anyone else | no | no | no |

Files are stored in Postgres, so they survive restarts on hosts with temporary disks.

## Run locally

Needs Node 22+ and PostgreSQL.

```sh
createdb trustvault && createdb trustvault_test
npm ci
export DATABASE_URL=postgres://USER:PASSWORD@localhost:5432/trustvault
npm start                      # http://localhost:3000, migrations run automatically

# Tests WIPE the database they use; its name must end in _test
TEST_DATABASE_URL=postgres://USER:PASSWORD@localhost:5432/trustvault_test npm test
```

`.env.example` lists the settings. The app does not read `.env` by itself.

## Deploy (Neon + Render, both free)

1. On neon.tech, create a project and copy the connection string.
2. Push this repository to GitHub.
3. On render.com choose **New > Blueprint** and select the repository.
4. Fill in `DATABASE_URL` (from Neon), `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
5. Open the URL. `/healthz` should answer `ok`.

A free Render service sleeps when idle, so the first request can take about a minute.
The audit IP address assumes one proxy; if the admin log shows a proxy's address, adjust
`TRUST_PROXY`. Keep `AUDIT_SECRET` unchanged, or old entries will fail verification.

## Try it (2 minutes)

1. Sign up two accounts, using two browsers or a private window.
2. As A, upload a PDF and share it with B as **view**.
3. As B, view it (watermarked). Change the URL from `/view` to `/download`: refused.
4. As A, revoke. As B, reload: the document is gone.
5. As A, open **Audit trail**: every step is there, including B's refused attempt.

## Audit check

```sh
npm run verify-audit                 # recompute the chain
npm run verify-audit -- 42:abc...    # also compare with an "audit-head" line from the logs
```

Security reasoning and known gaps: [THREATS.md](THREATS.md). AI usage: [PROMPTS.md](PROMPTS.md).

The preview renderer is [MuPDF](https://mupdf.com/), licensed AGPL.
Live app: https://trustvault-f9s8.onrender.com
Demo video: https://drive.google.com/file/d/1ul_X5dePw-SAz4zyeZsJOHVMSSA4M2s8/view?usp=drive_link

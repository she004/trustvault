# Threat model

Attacker we assume: anyone on the internet, including a signed-up user who was never given a
document, a user whose access was revoked, and a recipient with view access who wants more.

Every row names the test that proves it. Run them with `npm test` (real HTTP, real Postgres).
Files: A = `test/access.test.js`, L = `test/audit.test.js`, W = `test/web.test.js`.

## Reaching a document that is not yours (G1)

| Way in | What stops it | Test |
|---|---|---|
| Change the id in a URL, call routes directly | Every document route goes through `withDocument` in `src/access.js`, which reads ownership and shares from the database | A "a stranger is refused on every route" |
| Probe which ids exist | No access returns the same 404 as a missing id; ids are random UUIDs | A "a real id and a made-up id get the same answer" |
| SQL injection or odd ids | Ids must match the UUID format; all queries are parameterised | A "malformed and hostile ids" |
| No cookie or a made-up cookie | Sessions are looked up server-side by SHA-256 of the token | A "anonymous and forged sessions" |
| Use someone else's share link | A link works only for the logged-in recipient; it grants nothing by itself | A "a share link is useless to anyone but its recipient" |
| See titles in lists or logs | Lists and the audit page are filtered by user id in SQL | A "lists never mention other people's documents" |

## Revocation (G2)

| Way in | What stops it | Test |
|---|---|---|
| Reuse the id, URL or link after revoke | Nothing is cached; the share row is read on every request and revoke deletes it | A "revoke stops every path" |
| Download that overlaps the revoke | Per-document lock held across check, audit write and read | A "overlaps a revoke" |
| Flood requests so the revoke has to wait | Postgres advisory locks queue fairly, so the revoke goes ahead of newer reads | A "cannot hold off a revoke" |
| Browser or proxy cache | `Cache-Control: no-store`, ETags off | A "exact file as an attachment" |
| Old link after sharing again | Re-sharing creates a new token | A "revoke stops every path" |

A request fully authorised before the revoke committed can still finish sending. Anything the
person already saved is theirs; software cannot take it back.

## Permission levels and owner-only control (G3, G4)

| Way in | What stops it | Test |
|---|---|---|
| View-only user calls the download URL | Server checks the level; 403 | A "view access cannot download" |
| View-only user saves what the viewer sends | The view route sends watermarked page images, never the original bytes | A "view access cannot download" |
| Non-owner posts to share, revoke or delete | `manage` needs owner or admin | A "non-owners cannot share" |
| Revoke URL mixing your document id with another's user | The delete is scoped to the authorised document | A "no power over another" |
| Admin reads files | Admin has no view or download right and cannot grant to themself | A "an admin can manage access" |
| Register the admin email first | Signup refuses it; the admin is created at boot and existing accounts are never promoted | W "nobody can register the admin address" |

## Audit trail (G5)

| Way in | What stops it | Test |
|---|---|---|
| Action happens without a log entry | Action and entry share one transaction | L "exactly one entry" |
| HEAD request logs a download that never happened | HEAD refused on those routes | L "HEAD requests" |
| Edit or delete through the app | No such route; database triggers also refuse UPDATE, DELETE, TRUNCATE | L "no route edits", "database itself refuses" |
| Edit or remove rows directly in the database | HMAC-SHA256 chain; the key is not in the database | L "bypasses the triggers" |
| Remove only the newest rows | Head is also printed to host logs; `npm run verify-audit -- seq:hash` compares | L "removing the newest entries" |
| Fork the chain with parallel writes | Writers take one advisory lock | L "concurrent writes" |
| Poison the chain with odd text | Text is normalised before hashing and storing | L "hostile text", "upper-case id" |

## Web attacks

| Way in | What stops it | Test |
|---|---|---|
| Stolen database exposes passwords or sessions | scrypt with per-user salt; only token hashes stored | W "never stored in the clear" |
| Replay a cookie after logout | Session row is deleted | W "logout invalidates" |
| CSRF | Per-session token, Origin check, SameSite=Lax | W "forms without the CSRF token" |
| XSS through filename or uploaded HTML | Escaped templates, CSP with no scripts, downloads always attachments | W "cannot run in the page" |
| Password guessing | Rate limit per address and account | W "rate limited" |
| Hostile file freezes or exhausts the server | Preview runs in a child process with time, memory and pixel limits and no secrets in its environment | W "cannot freeze the server", "huge image" |
| Huge uploads | 5 MB limit, 25 documents per user | W "oversized uploads" |
| Dropped database connection kills the app | Error listener on connections in use | W "dropped database connection" |

## Known gaps (not fixed)

- **Email addresses are not verified.** Someone could register a colleague's address first and
  receive what is shared to it. The owner sees the recipient's name after sharing. A real
  deployment needs email verification or invitations.
- **Someone with database owner rights and the audit key** can rewrite the whole log. Without the
  key they can still drop the newest rows, which only an anchor from the logs reveals. A stronger
  setup runs the app as a role that does not own `audit_log` and ships entries elsewhere.
- **View access cannot prevent screenshots.** The watermark only identifies the source.
- **Admins are trusted.** They cannot open a file directly but could share it to a second account.
  That share is logged.
- **Signup and sharing reveal whether an email is registered.**
- **Rate limits are in memory**, so they reset on restart. Rate-limited logins are not logged.
- **No global storage cap**; many accounts could fill a free database.
- **The audit page re-verifies the whole log** on each load, which will slow down as it grows.

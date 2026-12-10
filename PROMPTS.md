# AI log

Tool: Claude. The build prompt was the assessment brief plus "build me a project which looks like
real one". Claude wrote the code and tests, then checked its own work two ways: by breaking the
access rules on purpose to see whether tests failed, and by giving the code to a second AI agent
with the instruction to attack it. The entries below are what those checks found. All are from the
first session.

## 2026-12-10 · 1. A revocation test that proved nothing (access control)
**Asked:** tests showing no download succeeds around a revoke.
**Produced:** four parallel download loops with a revoke in the middle. It passed.
**Wrong:** it still passed after the database lock was deleted. A request sent after the revoke
response sees the committed delete with or without a lock, so the overlap was never tested.
**Instead:** a test that pauses a revoke before commit and sends a download into the gap.
**Commit:** [d5870f5](../../commit/d5870f5)

## 2026-12-10 · 2. A recipient could hold off their own revocation (access control)
**Asked:** revoke must take effect immediately.
**Produced:** `SELECT ... FOR SHARE` for reads and `FOR UPDATE` for revoke, with a comment saying
this made revoke safe.
**Wrong:** new shared row locks keep overtaking a waiting writer. The reviewing agent flooded the
view and download routes and a revoke took up to 38 seconds. A new test reproduced it at 8 seconds,
ending only when the flood stopped.
**Instead:** a per-document advisory lock, which Postgres queues in order.
**Commit:** [e2b7a51](../../commit/e2b7a51)

## 2026-12-10 · 3. "Tamper-evident" had a hole (audit trail)
**Asked:** a log that cannot be quietly edited.
**Produced:** an HMAC hash chain, with a comment saying any removed row breaks it.
**Wrong:** removing the newest rows leaves a shorter chain that is still valid. The page said
"Integrity check passed" after 20 rows were deleted.
**Instead:** print each new head to the host's logs and let the verifier compare against it. This
only detects the loss if someone runs the check, which THREATS.md says.
**Commit:** [77a8f07](../../commit/77a8f07)

## 2026-12-10 · 4. A tiny file could freeze the whole app
**Asked:** view-only users get watermarked images instead of the file.
**Produced:** rendering inside the web server process, limited to 10 pages.
**Wrong:** a page limit does not bound work. A 979-byte PDF took 48 seconds and blocked every other
request; a large PNG used 2.3 GB of memory.
**Instead:** render in a child process that is killed on time or memory limits, one at a time.
**Commit:** [eaeacda](../../commit/eaeacda)

## 2026-12-10 · 5. A dropped database connection crashed the server
**Asked:** a database layer fit for a hosted Postgres.
**Produced:** `pool.on('error')`, which looks like it covers connection errors.
**Wrong:** it only covers idle connections. Losing one in use killed the process.
**Instead:** a listener on every connection. While checking this, the first probe script crashed for
its own reason (an unhandled promise), which had to be fixed before the result meant anything.
**Commit:** [0d75105](../../commit/0d75105)

## 2026-12-10 · 6. The admin page promised more than the code did (access control)
**Produced:** "They cannot open file contents."
**Wrong:** an admin can share a document to a second account and download it from there.
**Instead:** reworded to say what is true. Admin sharing stays because the brief allows it.
**Commit:** [b360ee6](../../commit/b360ee6)

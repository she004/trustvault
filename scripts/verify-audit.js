// Usage: DATABASE_URL=... AUDIT_SECRET=... npm run verify-audit [-- <seq>:<hash>]
// Pass the latest "audit-head" line from the server logs to also detect rows
// removed from the end of the log.
const { verifyChain } = require('../src/audit');
const { pool } = require('../src/db');

const [seq, hash] = (process.argv[2] || '').split(':');

verifyChain(hash ? { seq: Number(seq), hash } : undefined).then(async (result) => {
  console.log(result.ok
    ? `OK: ${result.count} entries, head ${result.count}:${result.head}`
    : `TAMPERED: chain breaks at entry ${result.brokenAt}`);
  await pool.end();
  process.exit(result.ok ? 0 : 1);
});

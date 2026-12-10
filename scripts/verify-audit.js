// Usage: DATABASE_URL=... AUDIT_SECRET=... npm run verify-audit
const { verifyChain } = require('../src/audit');
const { pool } = require('../src/db');

verifyChain().then(async (result) => {
  console.log(result.ok
    ? `OK: ${result.count} entries, head ${result.head}`
    : `TAMPERED: chain breaks at entry ${result.brokenAt}`);
  await pool.end();
  process.exit(result.ok ? 0 : 1);
});

const fs = require('node:fs');
const path = require('node:path');
const { pool, transaction } = require('./db');

const dir = path.join(__dirname, '..', 'migrations');

// Applies each migrations/*.sql file once, in name order.
async function migrate() {
  await transaction(async (client) => {
    await client.query('SELECT pg_advisory_xact_lock(727001)');
    await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)');
    const done = new Set((await client.query('SELECT name FROM schema_migrations')).rows.map((r) => r.name));
    for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()) {
      if (done.has(name)) continue;
      await client.query(fs.readFileSync(path.join(dir, name), 'utf8'));
      await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [name]);
      console.log(`Applied migration ${name}`);
    }
  });
}

module.exports = { migrate };

if (require.main === module) {
  migrate().then(() => pool.end()).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

const { Pool } = require('pg');
const config = require('./config');

const pool = new Pool({ connectionString: config.databaseUrl, max: 10 });
const logError = (err) => console.error('Database connection error:', err.message);
pool.on('error', logError);                              // idle connections
pool.on('connect', (client) => client.on('error', logError)); // connections in use

// Runs fn inside one transaction. The action and its audit entry both go through
// the same client, so either both are saved or neither is.
async function transaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    client.afterCommit = [];
    const result = await fn(client);
    await client.query('COMMIT');
    client.afterCommit.forEach((task) => task());
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { pool, transaction };

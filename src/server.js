const config = require('./config');
const { migrate } = require('./migrate');
const { ensureAdmin } = require('./bootstrap');
const { createApp } = require('./app');

async function main() {
  await migrate();
  await ensureAdmin();
  createApp().listen(config.port, () => console.log(`TrustVault listening on port ${config.port}`));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

import { createApp } from './app.js';
import { assertSafeConfig, config } from './config.js';
import { aiStatus } from './services/aiProvider.js';
import { abortAll, expireResults } from './services/scanManager.js';
import { removeActiveDirsSync, sweepOrphans } from './utils/cleanup.js';

assertSafeConfig();
// Anything older than the longest plausible scan was left by a crash.
const STALE_MS = 2 * 3_600_000;
await sweepOrphans(STALE_MS);
setInterval(() => {
  expireResults();
  void sweepOrphans(STALE_MS);
}, 5 * 60_000).unref();

const server = createApp().listen(config.port, config.host, (err?: Error) => {
  if (err) {
    console.error(`Could not start: ${err.message}`);
    process.exit(1);
  }
  console.log(`CodeSentinel API listening on http://${config.host}:${config.port}`);
  const ai = aiStatus();
  console.log(`  AI provider: ${ai.ready ? `${ai.label} (${ai.model})` : 'none, static checks only (free)'}`);
  if (!ai.ready && config.aiProvider && config.aiProvider !== 'none') console.warn(`  ${ai.setup}`);
  console.log(`  Sign-in: ${config.firebaseProjectId ? 'Firebase' : config.allowUnauthenticated ? 'none (local use only)' : 'NOT CONFIGURED, requests will be refused'}`);
});

const shutdown = () => {
  abortAll();
  removeActiveDirsSync();
  server.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

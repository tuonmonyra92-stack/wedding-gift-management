'use strict';

const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { getDatabaseId, ROOT } = require('./config.cjs');

function deploy() {
  getDatabaseId();
  const buildScript = path.join(ROOT, 'cloudflare', 'build-assets.cjs');
  const build = spawnSync(process.execPath, [buildScript], {
    cwd: ROOT,
    stdio: 'inherit',
    windowsHide: true
  });
  if (build.error) throw build.error;
  if (build.status !== 0) {
    throw new Error(`Cloudflare asset build exited with status ${build.status}.`);
  }

  const executable = path.join(ROOT, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const result = spawnSync(process.execPath, [executable, 'deploy'], {
    cwd: ROOT,
    stdio: 'inherit',
    windowsHide: true
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`Wrangler deploy exited with status ${result.status}.`);
  }
}

if (require.main === module) {
  try {
    deploy();
  } catch (error) {
    console.error(`Cloudflare deployment stopped: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { deploy };

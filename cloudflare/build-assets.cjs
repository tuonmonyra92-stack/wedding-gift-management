'use strict';

const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const output = path.join(__dirname, 'public');
const assets = [
  ['Wedding_Gift_Management.html', 'index.html'],
  ['login.html', 'login.html']
];
const allowedOutput = new Set(assets.map(([, destination]) => destination));

fs.mkdirSync(output, { recursive: true });
for (const entry of fs.readdirSync(output)) {
  if (!allowedOutput.has(entry)) {
    throw new Error(`Unexpected public asset "${entry}" in ${output}; remove it before building.`);
  }
}

for (const [source, destination] of assets) {
  fs.copyFileSync(path.join(root, source), path.join(output, destination));
}

console.log(`Prepared ${assets.length} private app assets in ${output}.`);

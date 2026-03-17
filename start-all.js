#!/usr/bin/env node
'use strict';
/**
 * start-all.js — Launches all servers and optionally runs tests.
 *
 * Usage:
 *   node start-all.js           # start servers, open browser at http://localhost:3003
 *   node start-all.js --test    # start servers, run automated tests, then exit
 */

const { spawn } = require('child_process');
const path      = require('path');

// Resolve directory from this file's location — safe even when cwd is unavailable
const DIR      = path.dirname(__filename);
const args     = process.argv.slice(2);
const runTests = args.includes('--test');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m',
  cyan: '\x1b[36m', green: '\x1b[32m',
  yellow: '\x1b[33m', magenta: '\x1b[35m',
};

function spawnServer(name, file, color) {
  const proc = spawn(process.execPath, [path.join(DIR, file)], {
    cwd:   DIR,          // explicit cwd fixes EPERM uv_cwd
    stdio: ['ignore', 'pipe', 'pipe'],
    env:   process.env,
  });
  proc.stdout.on('data', d => process.stdout.write(`${color}[${name}]${C.reset} ${d}`));
  proc.stderr.on('data', d => process.stderr.write(`${color}[${name}]${C.reset} ${d}`));
  proc.on('exit', code => {
    if (code !== null && code !== 0)
      console.error(`${color}[${name}] exited with code ${code}${C.reset}`);
  });
  return proc;
}

console.log(`\n${C.bold}${C.cyan}OAuth 2.0 / OIDC Playground${C.reset}`);
console.log(`${C.cyan}${'─'.repeat(50)}${C.reset}\n`);

// IdP must start before AS — AS fetches IdP JWKS on boot (retries every 2s if not ready)
const idp    = spawnServer('IdP   ', 'idp-server.js',      C.yellow);
const as     = spawnServer('AS    ', 'auth-server.js',     C.cyan);
const rs     = spawnServer('RS    ', 'resource-server.js', C.green);
const client = !runTests ? spawnServer('Client', 'client.js', C.magenta) : null;

if (!runTests) {
  console.log(`${C.bold}Servers starting...${C.reset}`);
  console.log(`  ${C.yellow}Identity Provider${C.reset}  http://localhost:3004`);
  console.log(`  ${C.cyan}Auth Server${C.reset}        http://localhost:3001`);
  console.log(`  ${C.green}Resource Server${C.reset}    http://localhost:3002`);
  console.log(`  ${C.magenta}Client App${C.reset}         http://localhost:3003  <- open in browser\n`);
  console.log(`Press Ctrl+C to stop.\n`);

  process.on('SIGINT', () => {
    console.log('\nShutting down...');
    [idp, as, rs, client].forEach(p => p?.kill());
    process.exit(0);
  });
} else {
  console.log(`Starting servers for automated tests...\n`);
  setTimeout(() => {
    const test = spawn(process.execPath, [path.join(DIR, 'test-all.js')], {
      cwd:   DIR,
      stdio: 'inherit',
      env:   process.env,
    });
    test.on('exit', code => {
      console.log('\nShutting down servers...');
      [idp, as, rs].forEach(p => p?.kill());
      process.exit(code || 0);
    });
  }, 2000);
}

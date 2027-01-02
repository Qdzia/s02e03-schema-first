import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';

const port = 41_000 + Math.floor(Math.random() * 10_000);
const hostname = 's02e03-test.up.railway.app';
const baseUrl = `http://127.0.0.1:${port}`;
const dataDir = `/tmp/s02e03-public-base-test-${process.pid}`;
const child = spawn(process.execPath, ['src/index.js'], {
  cwd: new URL('..', import.meta.url),
  env: {
    ...process.env,
    HOST: '127.0.0.1',
    PORT: String(port),
    PUBLIC_BASE_URL: hostname,
    NODE_ENV: 'production',
    DATA_DIR: dataDir
  },
  stdio: ['ignore', 'pipe', 'pipe']
});
let output = '';
child.stdout.setEncoding('utf8').on('data', value => { output += value; });
child.stderr.setEncoding('utf8').on('data', value => { output += value; });

function get(path, hostHeader) {
  return new Promise((resolve, reject) => {
    const request = httpRequest(`${baseUrl}${path}`, { headers: { host: hostHeader } }, response => {
      let body = '';
      response.setEncoding('utf8').on('data', chunk => { body += chunk; });
      response.on('end', () => resolve({ status: response.statusCode, body }));
    });
    request.on('error', reject);
    request.end();
  });
}

test('production accepts a bare HTTPS host and restricts Host headers', async t => {
  t.after(async () => {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await once(child, 'exit');
    }
    await rm(dataDir, { recursive: true, force: true });
  });

  const until = Date.now() + 8000;
  let response;
  while (Date.now() < until) {
    if (child.exitCode !== null) throw new Error(`Server exited early: ${output}`);
    try {
      response = await get('/.well-known/oauth-protected-resource/mcp', `${hostname}:${port}`);
      break;
    } catch {
      await delay(100);
    }
  }

  assert.ok(response, `Server did not start: ${output}`);
  assert.equal(response.status, 200, response.body);
  const metadata = JSON.parse(response.body);
  assert.equal(metadata.resource, `https://${hostname}/mcp`);

  const rejected = await get('/health', `attacker.invalid:${port}`);
  assert.equal(rejected.status, 403);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

const port = 31_000 + Math.floor(Math.random() * 10_000);
const baseUrl = `http://127.0.0.1:${port}`;
const dataDir = `/tmp/s02e03-test-${process.pid}`;
const child = spawn(process.execPath, ['src/index.js'], {
  cwd: new URL('..', import.meta.url),
  env: { ...process.env, HOST: '127.0.0.1', PORT: String(port), PUBLIC_BASE_URL: baseUrl, DATA_DIR: dataDir, OPENROUTER_API_KEY: '', OPENAI_API_KEY: '' },
  stdio: ['ignore', 'pipe', 'pipe']
});
let stdout = '';
let stderr = '';
child.stdout.setEncoding('utf8').on('data', value => { stdout += value; });
child.stderr.setEncoding('utf8').on('data', value => { stderr += value; });

async function readMcpResponse(response) {
  const body = await response.text();
  const data = body.split(/\r?\n/).find(line => line.startsWith('data: '));
  return JSON.parse(data ? data.slice(6) : body);
}

async function waitForServer() {
  const until = Date.now() + 8000;
  while (Date.now() < until) {
    if (child.exitCode !== null) throw new Error(`Server exited early. stdout=${stdout} stderr=${stderr}`);
    try {
      const response = await fetch(`${baseUrl}/health`);
      if (response.ok) return;
    } catch {}
    await delay(100);
  }
  throw new Error(`Server did not start. stdout=${stdout} stderr=${stderr}`);
}

test('public metadata, authorization and protected MCP tools work', async t => {
  t.after(async () => {
    child.kill('SIGTERM');
    await new Promise(resolve => child.once('exit', resolve));
    await import('node:fs/promises').then(fs => fs.rm(dataDir, { recursive: true, force: true }));
  });
  await waitForServer();

  const docs = await fetch(`${baseUrl}/docs`);
  assert.equal(docs.status, 200);
  const docsHtml = await docs.text();
  assert.match(docsHtml, /transcribe/);
  assert.match(docsHtml, /openai\/whisper-large-v3-turbo/);
  assert.doesNotMatch(docsHtml, /openai\/whisper-1/);

  const prmResponse = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`);
  assert.equal(prmResponse.status, 200);
  const prm = await prmResponse.json();
  assert.equal(prm.resource, `${baseUrl}/mcp`);
  assert.equal(prm.resource_documentation, `${baseUrl}/docs`);
  assert.deepEqual(prm.authorization_servers, [baseUrl + '/']);

  const originRejected = await fetch(`${baseUrl}/mcp`, {
    method: 'POST', headers: { origin: 'https://attacker.invalid', 'content-type': 'application/json' },
    body: '{}'
  });
  assert.equal(originRejected.status, 403);

  const unauthorized = await fetch(`${baseUrl}/mcp`, {
    method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } } })
  });
  assert.equal(unauthorized.status, 401);
  assert.match(unauthorized.headers.get('www-authenticate'), /resource_metadata=/);

  const register = await fetch(`${baseUrl}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'S02E03 test', redirect_uris: ['http://127.0.0.1/callback'], token_endpoint_auth_method: 'none', grant_types: ['authorization_code'], response_types: ['code'] })
  });
  const registrationText = await register.text();
  assert.equal(register.status, 201, registrationText);
  const client = JSON.parse(registrationText);

  const verifier = 'test-verifier-long-enough-0123456789-abcdefghijklmnopqrstuvwxyz';
  const challenge = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))).toString('base64url');
  const authUrl = new URL(`${baseUrl}/authorize`);
  for (const [key, value] of Object.entries({ response_type: 'code', client_id: client.client_id, redirect_uri: client.redirect_uris[0], code_challenge: challenge, code_challenge_method: 'S256', scope: 'mcp:tools', state: 'test-state', resource: `${baseUrl}/mcp` })) authUrl.searchParams.set(key, value);
  const authorize = await fetch(authUrl, { redirect: 'manual' });
  assert.equal(authorize.status, 200);
  const csp = authorize.headers.get('content-security-policy');
  assert.doesNotMatch(csp, /form-action/);
  const cookieName = 'mcp_authorization';
  const cookie = authorize.headers.get('set-cookie').match(new RegExp(`${cookieName}=([^;]+)`))[1];
  const html = await authorize.text();
  const transaction = html.match(/name="transaction" value="([^"]+)"/)[1];

  const rejected = await fetch(`${baseUrl}/authorize/approve`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ transaction })
  });
  assert.equal(rejected.status, 400);

  const approved = await fetch(`${baseUrl}/authorize/approve`, {
    method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `${cookieName}=${cookie}` },
    body: new URLSearchParams({ transaction })
  });
  assert.equal(approved.status, 303, await approved.text());
  const code = new URL(approved.headers.get('location')).searchParams.get('code');
  assert.ok(code);

  const tokenResponse = await fetch(`${baseUrl}/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: client.client_id, code, code_verifier: verifier, redirect_uri: client.redirect_uris[0], resource: `${baseUrl}/mcp` })
  });
  const tokenText = await tokenResponse.text();
  assert.equal(tokenResponse.status, 200, tokenText);
  const token = JSON.parse(tokenText).access_token;
  const authHeaders = { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-11-25' };

  const initialize = await fetch(`${baseUrl}/mcp`, {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } } })
  });
  assert.equal(initialize.status, 200, `${await initialize.text()}\n${stderr}`);
  const sessionId = initialize.headers.get('mcp-session-id');
  assert.ok(sessionId);
  authHeaders['mcp-session-id'] = sessionId;

  const initialized = await fetch(`${baseUrl}/mcp`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
  assert.equal(initialized.status, 202);

  const list = await fetch(`${baseUrl}/mcp`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
  assert.equal(list.status, 200);
  const tools = (await readMcpResponse(list)).result.tools;
  assert.deepEqual(tools.map(tool => tool.name).sort(), ['memo_search', 'memo_write', 'transcribe', 'upload']);
  assert.ok(tools.every(tool => tool.outputSchema));

  const modernRequest = async (id, method, params = {}) => {
    const headers = { ...authHeaders, 'mcp-protocol-version': '2026-07-28', 'mcp-method': method };
    if (method === 'tools/call') headers['mcp-name'] = params.name;
    const body = { jsonrpc: '2.0', id, method, params: { ...params, _meta: {
      'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientInfo': { name: 's02e03-test', version: '1.0.0' },
      'io.modelcontextprotocol/clientCapabilities': {}
    } } };
    const response = await fetch(`${baseUrl}/mcp`, { method: 'POST', headers, body: JSON.stringify(body) });
    const responseText = await response.text();
    assert.equal(response.status, 200, responseText);
    return JSON.parse(responseText);
  };
  const discovery = await modernRequest(10, 'server/discover');
  assert.deepEqual(discovery.result.supportedVersions, ['2026-07-28']);
  const oldDiscoverHeaders = { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'server/discover' };
  const oldDiscover = await fetch(`${baseUrl}/mcp`, {
    method: 'POST', headers: oldDiscoverHeaders,
    body: JSON.stringify({ jsonrpc: '2.0', id: 13, method: 'server/discover', params: { _meta: {
      'io.modelcontextprotocol/protocolVersion': '2025-11-25',
      'io.modelcontextprotocol/clientInfo': { name: 'old-client', version: '1.0.0' },
      'io.modelcontextprotocol/clientCapabilities': {}
    } } })
  });
  assert.equal(oldDiscover.status, 400);
  const oldPayload = await readMcpResponse(oldDiscover);
  assert.equal(oldPayload.error.code, -32022);
  assert.deepEqual(oldPayload.error.data.supported, ['2026-07-28']);
  const modernTools = await modernRequest(11, 'tools/list');
  assert.deepEqual(modernTools.result.tools.map(tool => tool.name).sort(), ['memo_search', 'memo_write', 'transcribe', 'upload']);
  const modernCall = await modernRequest(12, 'tools/call', { name: 'memo_write', arguments: { text: 'modern request' } });
  assert.equal(modernCall.result.structuredContent.id.length, 36);

  const call = async (id, name, args) => {
    const response = await fetch(`${baseUrl}/mcp`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) });
    assert.equal(response.status, 200);
    return (await readMcpResponse(response)).result;
  };
  const saved = await call(3, 'memo_write', { text: 'S02E03 note for testing' });
  assert.equal(saved.structuredContent.id.length, 36);
  const found = await call(4, 'memo_search', { query: 'note for testing' });
  assert.equal(found.structuredContent.notes.length, 1);
  assert.equal(found.structuredContent.notes[0].text, 'S02E03 note for testing');
  const uploaded = await call(5, 'upload', { filename: 'proof.txt', content: 'public proof', encoding: 'utf8', mimeType: 'text/plain' });
  const downloaded = await fetch(uploaded.structuredContent.url);
  assert.equal(await downloaded.text(), 'public proof');
  const largeUploaded = await call(5, 'upload', { filename: 'large.txt', content: 'x'.repeat(200_000), encoding: 'utf8', mimeType: 'text/plain' });
  assert.match(largeUploaded.structuredContent.url, /\/files\/[^/]+$/);
  const largeDownloaded = await fetch(largeUploaded.structuredContent.url);
  assert.equal((await largeDownloaded.text()).length, 200_000);
  assert.equal((await fetch(`${baseUrl}/files/not-a-real-id`)).status, 404);
  const badAudio = await call(6, 'transcribe', { url: 'http://127.0.0.1/private.wav' });
  assert.equal(badAudio.isError, true);
  assert.match(badAudio.content[0].text, /HTTPS/);
  const missingAudio = await call(7, 'transcribe', { url: 'https://hq.mega.dev/media/s02e03/missing.mp3' });
  assert.equal(missingAudio.isError, true);
  assert.match(missingAudio.content[0].text, /https:\/\/hq\.mega\.dev\/media\/s02e03\/missing\.mp3/);
  assert.match(missingAudio.content[0].text, /HTTP 404/);
  const htmlAudio = await call(8, 'transcribe', { url: 'https://hq.mega.dev/login' });
  assert.equal(htmlAudio.isError, true);
  assert.match(htmlAudio.content[0].text, /https:\/\/hq\.mega\.dev\/login/);
  assert.match(htmlAudio.content[0].text, /not an audio file/);
  const calibrationAudio = await call(9, 'transcribe', { url: 'https://hq.mega.dev/media/calibration/calibration-fdadf085.mp3' });
  assert.equal(calibrationAudio.isError, true);
  assert.match(calibrationAudio.content[0].text, /Transcription for audio URL/);
  assert.match(calibrationAudio.content[0].text, /calibration-fdadf085\.mp3/);
});

import { randomBytes, createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';
import { isInitializeRequest, SUPPORTED_PROTOCOL_VERSIONS } from '@modelcontextprotocol/sdk/types.js';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { Agent, fetch as undiciFetch } from 'undici';

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = path.resolve(process.env.DATA_DIR || './data');
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL;
const MAX_FILE_BYTES = Number(process.env.MAX_FILE_BYTES || 10 * 1024 * 1024);
const MAX_AUDIO_BYTES = Number(process.env.MAX_AUDIO_BYTES || 25 * 1024 * 1024);
const MODERN_PROTOCOL_VERSION = '2026-07-28';
const MODERN_PROTOCOL_META = 'io.modelcontextprotocol/protocolVersion';

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
const db = new DatabaseSync(path.join(DATA_DIR, 'server.sqlite'));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS memos (id TEXT PRIMARY KEY, text TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, filename TEXT NOT NULL, mime_type TEXT NOT NULL, content BLOB NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, metadata TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_codes (code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT, state TEXT, expires_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_tokens (token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
`);

const hash = value => createHash('sha256').update(value).digest('hex');
const randomToken = () => randomBytes(32).toString('base64url');
const constantTimeEqual = (left, right) => {
  const a = Buffer.from(left || '');
  const b = Buffer.from(right || '');
  return a.length === b.length && timingSafeEqual(a, b);
};
const dbGet = (sql, ...params) => db.prepare(sql).get(...params);
const dbRun = (sql, ...params) => db.prepare(sql).run(...params);
const publicBase = () => {
  const base = PUBLIC_BASE_URL || `http://localhost:${PORT}`;
  const url = new URL(process.env.NODE_ENV === 'production' && !/^https?:\/\//i.test(base) ? `https://${base}` : base);
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new Error('PUBLIC_BASE_URL must be a bare HTTP or HTTPS origin without credentials, path, query, or fragment');
  if (process.env.NODE_ENV === 'production' && url.protocol !== 'https:') throw new Error('PUBLIC_BASE_URL must use HTTPS in production');
  return url;
};

const clientsStore = {
  getClient(clientId) {
    const row = dbGet('SELECT metadata FROM oauth_clients WHERE client_id = ?', clientId);
    return row ? JSON.parse(row.metadata) : undefined;
  },
  registerClient(metadata) {
    dbRun('INSERT INTO oauth_clients (client_id, metadata) VALUES (?, ?)', metadata.client_id, JSON.stringify(metadata));
    return metadata;
  }
};

const oauthProvider = {
  clientsStore,
  async authorize(client, params, res) {
    if (params.resource?.href !== new URL('/mcp', publicBase()).href) throw new Error('Authorization resource does not match this MCP server');
    const transaction = randomToken();
    dbRun('INSERT INTO oauth_codes (code_hash, client_id, challenge, redirect_uri, scope, resource, state, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      `pending:${hash(transaction)}`, client.client_id, params.codeChallenge, params.redirectUri,
      (params.scopes || []).join(' '), params.resource?.href || null, params.state || null, Date.now() + 10 * 60 * 1000);
    const clientName = escapeHtml(client.client_name || client.client_id);
    const approveUrl = new URL('/authorize/approve', publicBase()).href;
    res.setHeader('Content-Security-Policy', `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${approveUrl} https://hq.mega.dev; base-uri 'none'; frame-ancestors 'none'`);
    res.setHeader('Cache-Control', 'no-store');
    const cookieName = publicBase().protocol === 'https:' ? '__Host-mcp_authorization' : 'mcp_authorization';
    res.cookie(cookieName, transaction, { httpOnly: true, secure: publicBase().protocol === 'https:', sameSite: 'lax', path: '/', maxAge: 10 * 60 * 1000 });
    res.type('html').send(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Authorize MCP access</title><main><h1>Allow ${clientName} to connect?</h1><p>This grants this client access to the memo, upload, and transcription tools on this server.</p><form method="post" action="/authorize/approve"><input type="hidden" name="transaction" value="${transaction}"><button type="submit">Allow this client</button></form><p>Do not approve if you did not start this connection.</p></main></html>`);
  },
  async challengeForAuthorizationCode(_client, authorizationCode) {
    const row = dbGet('SELECT challenge FROM oauth_codes WHERE code_hash = ? AND expires_at > ?', hash(authorizationCode), Date.now());
    if (!row) throw new Error('Invalid or expired authorization code');
    return row.challenge;
  },
  async exchangeAuthorizationCode(client, authorizationCode, _codeVerifier, redirectUri, resource) {
    const codeHash = hash(authorizationCode);
    const row = dbGet('SELECT * FROM oauth_codes WHERE code_hash = ? AND client_id = ? AND expires_at > ?', codeHash, client.client_id, Date.now());
    if (!row || (redirectUri && row.redirect_uri !== redirectUri) || (resource && resource.href !== row.resource)) throw new Error('Invalid or expired authorization code');
    dbRun('DELETE FROM oauth_codes WHERE code_hash = ?', codeHash);
    const token = randomToken();
    const expiresAt = Date.now() + 60 * 60 * 1000;
    dbRun('INSERT INTO oauth_tokens (token_hash, client_id, scope, resource, expires_at) VALUES (?, ?, ?, ?, ?)',
      hash(token), client.client_id, row.scope, row.resource, expiresAt);
    return { access_token: token, token_type: 'bearer', expires_in: 3600, scope: row.scope };
  },
  async exchangeRefreshToken() { throw new Error('Refresh tokens are not issued by this server'); },
  async verifyAccessToken(token) {
    const row = dbGet('SELECT * FROM oauth_tokens WHERE token_hash = ? AND revoked = 0 AND expires_at > ?', hash(token), Date.now());
    if (!row) throw new Error('Invalid or expired token');
    return { token, clientId: row.client_id, scopes: row.scope ? row.scope.split(' ') : [], expiresAt: Math.floor(row.expires_at / 1000), resource: row.resource ? new URL(row.resource) : undefined };
  },
  async revokeToken(_client, request) { dbRun('UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?', hash(request.token)); }
};

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}
function result(value) {
  return { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value };
}

function createServer() {
  const server = new McpServer({ name: 'memo-upload-transcribe', version: '1.0.0' }, { capabilities: { tools: {} } });
  server.server.setRequestHandler(z.object({ method: z.literal('server/discover'), params: z.object({ _meta: z.record(z.string(), z.unknown()).optional() }).optional() }), async request => {
    const requestedVersion = request.params?._meta?.[MODERN_PROTOCOL_META];
    if (requestedVersion !== MODERN_PROTOCOL_VERSION) throw Object.assign(new Error(`Unsupported protocol version: ${requestedVersion}`), { code: -32022, data: { supported: [MODERN_PROTOCOL_VERSION], requested: requestedVersion } });
    return ({
    resultType: 'complete',
    supportedVersions: [MODERN_PROTOCOL_VERSION],
    capabilities: { tools: {} },
    _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'memo-upload-transcribe', version: '1.0.0' } },
    instructions: 'This server provides memo, upload, and Polish audio transcription tools.',
    ttlMs: 300_000,
    cacheScope: 'public'
  });
  });
  const modernMethods = ['ping', 'tools/list', 'tools/call'];
  const requestHandlers = server.server._requestHandlers;
  for (const method of modernMethods) {
    const handler = requestHandlers.get(method);
    if (handler) requestHandlers.set(method, async (request, extra) => {
      const version = request.params?._meta?.[MODERN_PROTOCOL_META];
      if (version === MODERN_PROTOCOL_VERSION) {
        const params = { ...request.params };
        delete params._meta;
        return handler({ ...request, params }, extra);
      }
      if (version === undefined) return handler(request, extra);
      throw Object.assign(new Error(`Unsupported protocol version: ${version}`), { code: -32022, data: { supported: [MODERN_PROTOCOL_VERSION], requested: version } });
    });
  }
  server.registerTool('memo_write', {
    title: 'Write a memo', description: 'Save a text note in the private memo store.',
    inputSchema: { text: z.string().min(1).max(100_000) },
    outputSchema: { id: z.string() }
  }, async ({ text }) => {
    const id = randomUUID();
    dbRun('INSERT INTO memos (id, text) VALUES (?, ?)', id, text);
    return result({ id });
  });
  server.registerTool('memo_search', {
    title: 'Search memos', description: 'Find saved notes by case-insensitive substring.',
    inputSchema: { query: z.string().min(1).max(1000) },
    outputSchema: { notes: z.array(z.object({ id: z.string(), text: z.string(), created_at: z.string() })) }
  }, async ({ query }) => {
    const notes = db.prepare("SELECT id, text, created_at FROM memos WHERE instr(lower(text), lower(?)) > 0 ORDER BY created_at DESC, rowid DESC LIMIT 50").all(query);
    return result({ notes });
  });
  server.registerTool('upload', {
    title: 'Upload a file', description: 'Store UTF-8 text or base64-encoded file content and return a public download link.',
    inputSchema: {
      filename: z.string().min(1).max(255), content: z.string().min(1),
      encoding: z.enum(['utf8', 'base64']).optional().default('utf8'),
      mimeType: z.string().max(255).optional().default('application/octet-stream')
    },
    outputSchema: { url: z.string().url() }
  }, async ({ filename, content, encoding, mimeType }) => {
    const safeName = path.basename(filename).replace(/[\x00-\x1f\x7f]/g, '_').slice(0, 255) || 'file';
    if (encoding === 'base64' && content.length > Math.ceil(MAX_FILE_BYTES * 4 / 3) + 8) throw new Error('Encoded file exceeds the configured size limit');
    if (encoding === 'utf8' && Buffer.byteLength(content, 'utf8') > MAX_FILE_BYTES) throw new Error('File exceeds the configured size limit');
    const bytes = Buffer.from(content, encoding);
    if (!bytes.length || bytes.length > MAX_FILE_BYTES) throw new Error(`File size must be between 1 and ${MAX_FILE_BYTES} bytes`);
    if (encoding === 'base64' && bytes.toString('base64').replace(/=+$/, '') !== content.replace(/\s/g, '').replace(/=+$/, '')) throw new Error('Content is not valid base64');
    const id = randomUUID();
    dbRun('INSERT INTO uploads (id, filename, mime_type, content) VALUES (?, ?, ?, ?)', id, safeName, mimeType, bytes);
    return result({ url: new URL(`/files/${id}`, publicBase()).href });
  });
  server.registerTool('transcribe', {
    title: 'Transcribe audio', description: 'Transcribe audio at a public HTTPS URL into Polish timestamped segments.',
    inputSchema: { url: z.string().url() },
    outputSchema: { segments: z.array(z.object({ start: z.number(), text: z.string() })) }
  }, async ({ url }) => {
    const audioUrl = new URL(url);
    if (audioUrl.protocol !== 'https:' || audioUrl.username || audioUrl.password) throw new Error('Audio URL must use HTTPS and must not include credentials.');
    const host = audioUrl.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) throw new Error(`Audio URL ${audioUrl.href} is not a public host.`);
    if (isIP(host)) {
      const normalized = host.toLowerCase();
      const blocked = isIP(normalized) === 4
        ? (() => { const [a, b] = normalized.split('.').map(Number); return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) || a >= 224; })()
        : normalized === '::' || normalized === '::1' || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:') || normalized.startsWith('ff') || normalized.startsWith('::ffff:');
      if (blocked) throw new Error(`Audio URL ${audioUrl.href} points to a private or local address.`);
    }
    try {
      const addresses = await dnsLookup(host, { all: true, verbatim: true });
      if (!addresses.length) throw new Error('hostname did not resolve');
      const privateAddress = addresses.find(({ address }) => {
        const normalized = address.toLowerCase();
        if (isIP(normalized) === 4) {
          const [a, b] = normalized.split('.').map(Number);
          return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
        }
        return normalized === '::' || normalized === '::1' || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:') || normalized.startsWith('ff') || (normalized.startsWith('::ffff:') && isIP(normalized.slice(7)) === 4);
      });
      if (privateAddress) throw new Error(`hostname resolved to a private or local address (${privateAddress.address})`);
    } catch (error) {
      throw new Error(`Audio URL ${audioUrl.href} could not be fetched: ${error.message}`);
    }
    let response;
    const audioDispatcher = new Agent({ connect: { lookup: (hostname, options, callback) => {
        dnsLookup(hostname, { ...options, all: true, verbatim: true }).then(addresses => {
          if (!addresses.length) return callback(new Error('hostname did not resolve'));
          const isPrivate = address => {
            const normalized = address.toLowerCase();
            if (isIP(normalized) === 4) {
              const [a, b] = normalized.split('.').map(Number);
              return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
            }
            if (normalized.startsWith('::ffff:')) return isPrivate(normalized.slice(7));
            return normalized === '::' || normalized === '::1' || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:') || normalized.startsWith('ff');
          };
          if (addresses.some(({ address }) => isPrivate(address))) return callback(new Error('hostname resolved to a private or local address'));
          const selected = addresses[0];
          if (options.all) return callback(null, addresses);
          callback(null, selected.address, selected.family);
        }).catch(callback);
      } } });
    try {
      response = await undiciFetch(audioUrl, { signal: AbortSignal.timeout(20_000), redirect: 'error', dispatcher: audioDispatcher, headers: { accept: 'audio/*,application/octet-stream' } });
    } catch (error) {
      await audioDispatcher.close();
      throw new Error(`Audio URL ${audioUrl.href} could not be fetched: ${error.message}`);
    }
    if (!response.ok) {
      await audioDispatcher.close();
      throw new Error(`Audio URL ${audioUrl.href} returned HTTP ${response.status}.`);
    }
    const contentType = response.headers.get('content-type')?.split(';')[0]?.toLowerCase() || 'application/octet-stream';
    if (!contentType.startsWith('audio/')) throw new Error(`Audio URL ${audioUrl.href} is not an audio file (content type ${contentType}).`);
    const declaredLength = Number(response.headers.get('content-length') || 0);
    if (declaredLength > MAX_AUDIO_BYTES) throw new Error(`Audio URL ${audioUrl.href} exceeds the configured size limit.`);
    const chunks = [];
    let audioSize = 0;
    try {
      for await (const chunk of response.body) {
        audioSize += chunk.length;
        if (audioSize > MAX_AUDIO_BYTES) throw new Error(`Audio URL ${audioUrl.href} exceeds the configured size limit.`);
        chunks.push(chunk);
      }
    } finally {
      await audioDispatcher.close();
    }
    const audio = Buffer.concat(chunks);
    if (!audio.length) throw new Error(`Audio URL ${audioUrl.href} is empty.`);
    const transcriptionKey = process.env.OPENROUTER_API_KEY || process.env.OPENAI_API_KEY;
    if (!transcriptionKey) throw new Error(`Transcription for audio URL ${audioUrl.href} is not configured: set OPENROUTER_API_KEY.`);
    const extension = ({ 'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/webm': 'webm', 'audio/ogg': 'ogg', 'audio/flac': 'flac', 'audio/aac': 'aac' })[contentType] || 'mp3';
    const providerUrl = process.env.OPENAI_BASE_URL || 'https://openrouter.ai/api/v1';
    const audioForm = new FormData();
    audioForm.set('model', process.env.TRANSCRIPTION_MODEL || 'openai/whisper-large-v3-turbo');
    audioForm.set('language', 'pl');
    audioForm.set('response_format', 'verbose_json');
    audioForm.set('timestamp_granularities[]', 'segment');
    audioForm.set('file', new Blob([audio], { type: contentType }), `audio.${extension}`);
    const transcriptionController = new AbortController();
    const transcriptionTimeout = setTimeout(() => transcriptionController.abort(), Number(process.env.TRANSCRIPTION_TIMEOUT_MS || 10_000));
    let transcriptionResponse;
    try {
      transcriptionResponse = await fetch(new URL(`${providerUrl.replace(/\/+$/, '')}/audio/transcriptions`), {
        method: 'POST',
        headers: { authorization: `Bearer ${transcriptionKey}`, 'HTTP-Referer': PUBLIC_BASE_URL || 'http://localhost', 'X-OpenRouter-Title': 'S02E03 MCP server' },
        body: audioForm,
        signal: transcriptionController.signal
      });
    } catch (error) {
      throw new Error(`Transcription provider failed for audio URL ${audioUrl.href}: ${error.message}`);
    } finally {
      clearTimeout(transcriptionTimeout);
    }
    const transcriptionBody = await transcriptionResponse.text();
    if (!transcriptionResponse.ok) throw new Error(`Transcription provider returned HTTP ${transcriptionResponse.status} for audio URL ${audioUrl.href}: ${transcriptionBody.slice(0, 500)}`);
    let transcription;
    try {
      transcription = JSON.parse(transcriptionBody);
    } catch {
      throw new Error(`Transcription provider returned invalid JSON for audio URL ${audioUrl.href}.`);
    }
    const segments = (transcription.segments || []).map(segment => ({ start: Number(segment.start), text: String(segment.text).trim() }));
    if (!segments.length && transcription.text) segments.push({ start: 0, text: String(transcription.text).trim() });
    return result({ segments });
  });
  return server;
}

const baseUrl = publicBase();
const app = createMcpExpressApp({ host: HOST, allowedHosts: [baseUrl.hostname] });
app.use(express.urlencoded({ extended: false, inflate: false, limit: '16kb' }));
const issuerUrl = new URL('/', baseUrl);
const mcpUrl = new URL('/mcp', baseUrl);
app.use(mcpAuthRouter({
  provider: oauthProvider, issuerUrl, baseUrl: issuerUrl,
  resourceServerUrl: mcpUrl,
  serviceDocumentationUrl: new URL('/docs', baseUrl),
  authorizationOptions: { resourceServerUrl: mcpUrl },
  resourceName: 'Memo, Upload and Transcribe MCP Server',
  scopesSupported: ['mcp:tools']
}));
app.post('/authorize/approve', (req, res) => {
  const transaction = String(req.body.transaction || '');
  const cookieName = publicBase().protocol === 'https:' ? '__Host-mcp_authorization' : 'mcp_authorization';
  const cookieValue = req.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(`${cookieName}=`))?.slice(cookieName.length + 1);
  if (!/^[A-Za-z0-9_-]{40,50}$/.test(transaction) || !cookieValue || !constantTimeEqual(cookieValue, transaction)) return res.status(400).send('Invalid or expired authorization request.');
  const pendingHash = `pending:${hash(transaction)}`;
  const row = dbGet('SELECT * FROM oauth_codes WHERE code_hash = ? AND expires_at > ?', pendingHash, Date.now());
  if (!row) return res.status(400).send('Invalid or expired authorization request.');
  const code = randomToken();
  dbRun('DELETE FROM oauth_codes WHERE code_hash = ?', pendingHash);
  dbRun('INSERT INTO oauth_codes (code_hash, client_id, challenge, redirect_uri, scope, resource, state, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    hash(code), row.client_id, row.challenge, row.redirect_uri, row.scope, row.resource, row.state, Date.now() + 5 * 60 * 1000);
  const target = new URL(row.redirect_uri);
  target.searchParams.set('code', code);
  if (row.state) target.searchParams.set('state', row.state);
  res.clearCookie(cookieName, { httpOnly: true, secure: publicBase().protocol === 'https:', sameSite: 'lax', path: '/' });
  res.redirect(303, target.href);
});

app.get('/files/:id', (req, res) => {
  const row = dbGet('SELECT filename, mime_type, content FROM uploads WHERE id = ?', req.params.id);
  if (!row) return res.status(404).send('Not found');
  res.set({ 'Content-Type': row.mime_type, 'Content-Disposition': `attachment; filename="${row.filename.replace(/["\\\r\n]/g, '_')}"`, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300' });
  res.send(row.content);
});
app.get('/docs', (_req, res) => res.type('html').send(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Memo, Upload and Transcribe MCP</title><main><h1>Memo, Upload and Transcribe MCP</h1><p>Connect an MCP client to <code>${escapeHtml(mcpUrl.href)}</code>. Authorization uses OAuth 2.1 authorization code with PKCE; the resource server requires an access token issued for this server.</p><h2>Tools</h2><ul><li><code>memo_write({text})</code> stores a note and returns its id.</li><li><code>memo_search({query})</code> finds notes and returns matching ids and text.</li><li><code>upload({filename,content,encoding?,mimeType?})</code> stores text or base64 content and returns a public URL.</li><li><code>transcribe({url})</code> fetches public HTTPS audio and returns Polish timestamped segments. It uses OpenRouter's Speech-to-Text API with <code>openai/whisper-large-v3-turbo</code> by default; configure <code>TRANSCRIPTION_MODEL</code> to change it.</li></ul><h2>Data and access</h2><p>OAuth clients need the resource owner's explicit approval. Memos, uploads, registered clients, and authorization records are stored in the configured SQLite database. Uploaded files are public to anyone with their unguessable URL; do not upload sensitive files.</p><p>Audio URLs are fetched by the server and submitted to the configured transcription provider. Do not use private or sensitive recordings without permission.</p></main></html>`));
app.get('/health', (_req, res) => res.json({ ok: true }));

const authMiddleware = requireBearerAuth({
  verifier: { verifyAccessToken: token => oauthProvider.verifyAccessToken(token) },
  requiredScopes: ['mcp:tools'],
  resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(mcpUrl),
  expectedResource: mcpUrl
});
const sessions = new Map();
const isModernMcpRequest = req => req.body?.method === 'server/discover' || req.headers['mcp-method'] === 'server/discover' || req.body?.params?._meta?.[MODERN_PROTOCOL_META] === MODERN_PROTOCOL_VERSION || req.headers['mcp-protocol-version'] === MODERN_PROTOCOL_VERSION;
const modernMcpHandler = async (req, res) => {
  const request = req.body;
  const requestMeta = request?.params?._meta;
  const requestedVersion = requestMeta?.[MODERN_PROTOCOL_META];
  if (request.method === 'server/discover' && requestedVersion === undefined) {
    const server = createServer();
    const discover = server.server._requestHandlers.get('server/discover');
    const result = await discover(request, { authInfo: req.auth, requestId: request.id, sessionId: undefined });
    res.set('Mcp-Method', 'server/discover');
    return res.status(200).json({ jsonrpc: '2.0', id: request.id, result });
  }
  if (requestedVersion !== MODERN_PROTOCOL_VERSION || req.headers['mcp-protocol-version'] !== requestedVersion) {
    return res.status(400).json({ jsonrpc: '2.0', id: request?.id ?? null, error: { code: -32022, message: 'Unsupported or mismatched protocol version', data: { supported: [MODERN_PROTOCOL_VERSION], requested: requestedVersion ?? req.headers['mcp-protocol-version'] } } });
  }
  if (!request || request.jsonrpc !== '2.0' || request.id === undefined || typeof request.method !== 'string') {
    return res.status(400).json({ jsonrpc: '2.0', id: request?.id ?? null, error: { code: -32600, message: 'Invalid JSON-RPC request' } });
  }
  const methodHeader = req.headers['mcp-method'];
  if (methodHeader !== request.method) return res.status(400).json({ jsonrpc: '2.0', id: request.id, error: { code: -32600, message: 'Mcp-Method does not match request method' } });
  if (request.method === 'tools/call' && req.headers['mcp-name'] !== request.params?.name) return res.status(400).json({ jsonrpc: '2.0', id: request.id, error: { code: -32600, message: 'Mcp-Name does not match tool name' } });
  const server = createServer();
  const handler = server.server._requestHandlers.get(request.method);
  if (!handler) return res.status(404).json({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: `Method not found: ${request.method}` } });
  try {
    const result = await handler(request, { authInfo: req.auth, requestId: request.id, sessionId: undefined, signal: AbortSignal.timeout(60_000) });
    res.set('Mcp-Method', request.method);
    if (request.method === 'tools/call') res.set('Mcp-Name', request.params.name);
    return res.status(200).json({ jsonrpc: '2.0', id: request.id, result });
  } catch (error) {
    const code = Number.isInteger(error.code) ? error.code : -32603;
    return res.status(200).json({ jsonrpc: '2.0', id: request.id, error: { code, message: error.message || 'Internal error', ...(error.data === undefined ? {} : { data: error.data }) } });
  }
};
const mcpHandler = async (req, res) => {
  const sessionId = req.headers['mcp-session-id'];
  const session = sessionId ? sessions.get(sessionId) : undefined;
  try {
    let transport;
    if (session) {
      transport = session.transport;
    } else if (sessionId) {
      return res.status(404).json({ jsonrpc: '2.0', error: { code: -32001, message: 'Session not found' }, id: null });
    } else if (!sessionId && isInitializeRequest(req.body)) {
      const sessionState = { transport: null };
      transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), onsessioninitialized: id => { sessionState.id = id; sessions.set(id, sessionState); } });
      sessionState.transport = transport;
      transport.onclose = () => { if (transport.sessionId) sessions.delete(transport.sessionId); };
      await createServer().connect(transport);
      await transport.handleRequest(req, res, req.body);
      return;
    } else {
      return res.status(400).json({ jsonrpc: '2.0', error: { code: -32000, message: 'Initialize first' }, id: null });
    }
    await transport.handleRequest(req, res, req.body);
  } catch (error) {
    console.error('MCP request failed:', error.stack || error);
    if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: req.body?.id ?? null });
  }
};
app.use('/mcp', (req, res, next) => {
  const origin = req.headers.origin;
  if (!origin) return next();
  try {
    if (new URL(origin).origin !== publicBase().origin) return res.status(403).json({ error: 'Origin not allowed' });
  } catch {
    return res.status(403).json({ error: 'Invalid Origin' });
  }
  next();
});
app.post('/mcp', authMiddleware, (req, res, next) => isModernMcpRequest(req) ? modernMcpHandler(req, res) : mcpHandler(req, res).catch(next));
app.get('/mcp', authMiddleware, (req, res) => {
  const session = sessions.get(req.headers['mcp-session-id']);
  if (!session) return res.status(req.headers['mcp-session-id'] ? 404 : 400).send('MCP session required');
  session.transport.handleRequest(req, res).catch(error => {
    console.error('MCP stream failed:', error.message);
    if (!res.headersSent) res.status(500).end();
  });
});
app.delete('/mcp', authMiddleware, (req, res) => {
  const sessionId = req.headers['mcp-session-id'];
  const session = sessions.get(sessionId);
  if (!session) return res.status(404).end();
  session.transport.close().catch(() => {});
  sessions.delete(sessionId);
  res.status(200).end();
});

const server = app.listen(PORT, HOST, () => console.log(`MCP server listening on ${HOST}:${PORT}`));
const stop = () => {
  server.close(() => {
    for (const { transport } of sessions.values()) transport.close().catch(() => {});
    db.close();
    process.exit(0);
  });
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);

# S02E03 — schema first

Remote Streamable HTTP MCP server with OAuth 2.1/PKCE authorization and four tools: `memo_write`, `memo_search`, `upload`, and `transcribe`.

## Local setup

Requires Node.js 22+ (the server uses the built-in `node:sqlite` module).

```sh
cp .env.example .env
npm ci
npm start
```

Set `PUBLIC_BASE_URL` to the exact public HTTPS origin before deployment. Set `OPENROUTER_API_KEY` and optionally `TRANSCRIPTION_MODEL` to enable Polish audio transcription through OpenRouter. Never commit `.env` or real keys.

## Endpoints

- MCP Streamable HTTP: `https://<host>/mcp`
- Protected Resource Metadata: `https://<host>/.well-known/oauth-protected-resource/mcp`
- Service documentation: `https://<host>/docs`
- Health check: `https://<host>/health`

All MCP requests require a bearer token issued for this server. The server supports the MCP protocol revisions supported by the installed TypeScript SDK, including `2025-11-25` and `2025-06-18`. OAuth clients are dynamically registered; a person must approve the connection in the browser. The OAuth authorization endpoint and token handling use the MCP TypeScript SDK's OAuth handlers.

The MCP server endpoint at `/mcp` returns HTTP 401 when no valid token is present. The SDK's protected-resource metadata advertises `/docs` as `resource_documentation`. The demo OAuth approval page is intended for this single-owner challenge project; review registered clients before granting access.

## Tools

- `memo_write({ text })` stores a note and returns `{ id }`.
- `memo_search({ query })` returns `{ notes: [{ id, text, created_at }] }` (maximum 50 matches).
- `upload({ filename, content, encoding?, mimeType? })` stores text or base64 data and returns `{ url }`. Files are public to anyone with the unguessable link; do not upload confidential data.
- `transcribe({ url })` fetches a public HTTPS audio URL and returns `{ segments: [{ start, text }] }`. Audio is sent to the configured transcription provider; the request timeout defaults to 10 seconds (`TRANSCRIPTION_TIMEOUT_MS` can override it). Do not use private recordings without permission.

Structured output schemas are declared for every tool. Uploads and notes use SQLite storage under `DATA_DIR`. Production deployments need a persistent mounted volume at `/data`.

## Deploy with Docker

Build and run the included Dockerfile on a host that provides a persistent volume and HTTPS. Configure `PUBLIC_BASE_URL`, `OPENROUTER_API_KEY` and optionally `TRANSCRIPTION_MODEL`. Keep the volume mounted at `/data`. Do not publish the service until the owner approves the host and any account, billing, or secret setup.

### Railway (Docker)

1. Create a Railway project from the GitHub repository and deploy the included Dockerfile.
2. Set `PUBLIC_BASE_URL` to the exact HTTPS origin Railway assigns (include `https://`), plus `NODE_ENV=production`.
3. Attach persistent storage at `/data`; the service stores OAuth registrations, tokens, notes, and uploaded bytes in SQLite there.
4. Set `DATA_DIR=/data` and add `OPENROUTER_API_KEY` in Railway's secret variable settings. The Docker entrypoint fixes ownership of the mounted volume and SQLite files before dropping privileges to the `node` user. Optionally set `TRANSCRIPTION_MODEL` (default `openai/whisper-large-v3-turbo`).
5. Deploy, then check `/health`, `/docs`, and `/.well-known/oauth-protected-resource/mcp` over HTTPS. An unauthenticated `GET /mcp` should return HTTP 401 with protected-resource metadata in `WWW-Authenticate`.

Do not use an ephemeral filesystem for a live instance: its SQLite data would be lost on restart or redeploy.

## Checks

```sh
npm test
```

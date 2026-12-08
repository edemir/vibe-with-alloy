/**
 * Antigravity UI Sidecar entrypoint for `vibe-builder` (`sidecar://vibe-builder/vibe-apps/`).
 *
 * Uses Antigravity's built-in `sidecar_sdk` (`SidecarApp`) when launched by Antigravity Desktop,
 * requiring zero npm dependencies. Also supports `--standalone` loopback HTTP mode for local
 * testing and preview outside Antigravity.
 */

import { readFileSync, realpathSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createPublisherClient,
  inspectWorkspace,
  resetSavedConfig,
  saveConfig,
} from './lib.mjs';

const INDEX_URL = new URL('./index.html', import.meta.url);

export function createHandlers({ env = process.env, client = createPublisherClient({ env }), allowLocalHttp = false } = {}) {
  const safe = (fn) => async (data = {}) => {
    try {
      return await fn(data || {});
    } catch (err) {
      return {
        ok: false,
        code: err?.code || 'ERROR',
        error: err?.message || 'Unexpected error.',
      };
    }
  };

  return {
    '/api/status': safe(async () => client.getStatus()),
    '/api/config/save': safe(async (data) => {
      saveConfig(data.publisherUrl, env, { allowLocalHttp });
      return client.getStatus();
    }),
    '/api/config/reset': safe(async () => {
      resetSavedConfig(env);
      return client.getStatus();
    }),
    '/api/apps/share': safe(async (data) => client.shareApp(data.app, data.share)),
    '/api/apps/info': safe(async (data) => client.getAppInfo(data.app)),
    '/api/apps/logs': safe(async (data) => client.getLogs(data.app, data.sinceMinutes)),
    '/api/apps/unpublish': safe(async (data) => client.unpublishApp(data.app)),
    '/api/workspace/inspect': safe(async (data) => inspectWorkspace(data.workspaceUri)),
  };
}

export function createStandaloneServer(opts = {}) {
  const handlers = createHandlers(opts);
  return http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(readFileSync(INDEX_URL, 'utf8'));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/preload.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end('// standalone mode\n');
      return;
    }
    const handler = handlers[url.pathname];
    if (handler && (req.method === 'POST' || req.method === 'GET')) {
      let body = {};
      if (req.method === 'POST') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (raw) {
          try {
            body = JSON.parse(raw);
          } catch {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'Invalid JSON body.' }));
            return;
          }
        }
      }
      const result = await handler(body);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(result));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Not found' }));
  });
}

async function start() {
  const standalone = process.argv.includes('--standalone');
  if (!standalone) {
    try {
      const { SidecarApp } = await import('sidecar_sdk');
      const app = new SidecarApp();
      const handlers = createHandlers();
      app.page('/', () => readFileSync(INDEX_URL, 'utf8'));
      for (const [route, handler] of Object.entries(handlers)) {
        app.api(route, handler);
      }
      app.run();
      return;
    } catch (err) {
      if (err?.code !== 'ERR_MODULE_NOT_FOUND') {
        throw err;
      }
      // Fall through to standalone HTTP server if `sidecar_sdk` isn't present.
    }
  }

  const port = Number(process.env.ANTIGRAVITY_SIDECAR_WEB_PORT || process.env.PORT || 0);
  const server = createStandaloneServer({ allowLocalHttp: true });
  server.listen(port, '127.0.0.1', () => {
    const addr = server.address();
    console.log(`Vibe Apps sidecar (standalone) listening on http://127.0.0.1:${addr.port}/`);
  });
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(path.resolve(process.argv[1]))).href === import.meta.url;
  } catch {
    return pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
  }
}

if (isEntrypoint()) {
  start().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

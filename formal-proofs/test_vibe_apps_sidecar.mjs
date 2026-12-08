import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  createPublisherClient,
  createTokenProvider,
  inspectWorkspace,
  parseWorkgroupSkill,
  resetSavedConfig,
  resolveConfig,
  saveConfig,
  validatePublisherUrl,
} from '../vibe-builder/sidecars/vibe-apps/lib.mjs';
import { createHandlers, createStandaloneServer } from '../vibe-builder/sidecars/vibe-apps/main.mjs';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'vibe-sidecar-test-'));
}

test('validatePublisherUrl enforces https and rejects credentials or bad schemes', () => {
  assert.equal(
    validatePublisherUrl('https://vibe-publisher-abc-uw.a.run.app/'),
    'https://vibe-publisher-abc-uw.a.run.app',
  );
  assert.throws(() => validatePublisherUrl('http://example.com'), /https:\/\//);
  assert.throws(() => validatePublisherUrl('javascript:alert(1)'), /https:\/\//);
  assert.throws(() => validatePublisherUrl('https://user:pass@example.com'), /credentials/);
  assert.equal(
    validatePublisherUrl('http://127.0.0.1:8080/', { allowLocalHttp: true }),
    'http://127.0.0.1:8080',
  );
});

test('config discovery prefers saved override > env > installed workgroup plugin/skill', (t) => {
  const tmp = makeTempDir();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const geminiDir = path.join(tmp, 'gemini');
  const dataDir = path.join(tmp, 'data');
  const wgSkillDir = path.join(geminiDir, 'config', 'plugins', 'acme-vibe-workgroup', 'skills', 'acme-vibe-workgroup');
  mkdirSync(wgSkillDir, { recursive: true });
  writeFileSync(
    path.join(wgSkillDir, 'SKILL.md'),
    `---
name: acme-vibe-workgroup
---
\`\`\`yaml
publisher_url: https://vibe-publisher-acme-uw.a.run.app
allowed_email_domains: acme.com
team_share: group:team@acme.com
builders_group: group:builders@acme.com
admin_contact: #help
\`\`\`
`,
  );

  const baseEnv = { ANTIGRAVITY_GEMINI_DIR: geminiDir, ANTIGRAVITY_EXECUTABLE_DATA_DIR: dataDir };

  // 1. Auto-discovered from workgroup plugin
  const fromWg = resolveConfig(baseEnv);
  assert.equal(fromWg.configured, true);
  assert.equal(fromWg.publisherUrl, 'https://vibe-publisher-acme-uw.a.run.app');
  assert.equal(fromWg.configSource, 'workgroup:acme-vibe-workgroup');
  assert.equal(fromWg.workgroup.teamShare, 'group:team@acme.com');

  // 2. Environment variable overrides workgroup
  const fromEnv = resolveConfig({ ...baseEnv, VIBE_PUBLISHER_URL: 'https://vibe-publisher-env-uw.a.run.app/' });
  assert.equal(fromEnv.publisherUrl, 'https://vibe-publisher-env-uw.a.run.app');
  assert.equal(fromEnv.configSource, 'env');

  // 3. Saved config overrides both env and workgroup
  saveConfig('https://vibe-publisher-saved-uw.a.run.app', baseEnv);
  const fromSaved = resolveConfig({ ...baseEnv, VIBE_PUBLISHER_URL: 'https://vibe-publisher-env-uw.a.run.app' });
  assert.equal(fromSaved.publisherUrl, 'https://vibe-publisher-saved-uw.a.run.app');
  assert.equal(fromSaved.configSource, 'saved');
  assert.equal(fromSaved.hasSavedOverride, true);

  // 4. Reset falls back to workgroup
  resetSavedConfig(baseEnv);
  const restored = resolveConfig(baseEnv);
  assert.equal(restored.publisherUrl, 'https://vibe-publisher-acme-uw.a.run.app');
  assert.equal(restored.configSource, 'workgroup:acme-vibe-workgroup');
});

test('parseWorkgroupSkill extracts fields and returns null without publisher_url', () => {
  assert.equal(parseWorkgroupSkill('no yaml here'), null);
  const parsed = parseWorkgroupSkill('publisher_url: "https://pub.example.com/"\nteam_share: group:t@e.com\n');
  assert.equal(parsed.publisherUrl, 'https://pub.example.com');
  assert.equal(parsed.teamShare, 'group:t@e.com');
});

test('publisher client retries once on 401 and calls share/logs/unpublish endpoints cleanly', async (t) => {
  const tmp = makeTempDir();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const env = {
    ANTIGRAVITY_GEMINI_DIR: path.join(tmp, 'empty-gemini'),
    ANTIGRAVITY_EXECUTABLE_DATA_DIR: path.join(tmp, 'data'),
    VIBE_PUBLISHER_URL: 'https://vibe-publisher-test-uw.a.run.app',
  };

  let tokenCalls = 0;
  const tokenProvider = createTokenProvider({
    env,
    runner: async () => {
      tokenCalls += 1;
      return { stdout: `tok-${tokenCalls}\n` };
    },
  });

  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, method: init.method, auth: init.headers.Authorization, body: init.body });
    if (url.endsWith('/v1/whoami') && init.headers.Authorization === 'Bearer tok-1') {
      return new Response(JSON.stringify({ detail: 'expired' }), { status: 401 });
    }
    if (url.endsWith('/v1/whoami')) {
      return new Response(JSON.stringify({
        email: 'admin@demir.altostrat.com',
        owner_slug: 'admin5372',
        allowed_domains: ['demir.altostrat.com'],
        team_share_enabled: true,
      }), { status: 200 });
    }
    if (url.endsWith('/v1/apps')) {
      return new Response(JSON.stringify({
        owner: 'admin@demir.altostrat.com',
        apps: [{ app: 'team-kanban', url: 'https://team-kanban.a.run.app', published: '2026-12-07', stale: false }],
      }), { status: 200 });
    }
    if (url.endsWith('/v1/apps/team-kanban/share')) {
      return new Response(JSON.stringify({ app: 'team-kanban', shared_with: 'group:team@demir.altostrat.com' }), { status: 200 });
    }
    if (url.includes('/v1/apps/team-kanban/logs?since_minutes=60')) {
      return new Response(JSON.stringify({
        app: 'team-kanban',
        since_minutes: 60,
        lines: [
          { time: '2026-12-07T21:55:12.123Z', severity: 'INFO', text: 'Listening on :8080' },
          { time: '2026-12-07T21:55:14.456Z', severity: 'DEFAULT', text: 'GET / 200' },
        ],
      }), { status: 200 });
    }
    if (url.endsWith('/v1/apps/team-kanban/unpublish')) {
      return new Response(JSON.stringify({ app: 'team-kanban', unpublished: true }), { status: 200 });
    }
    if (url.endsWith('/v1/apps/team-kanban')) {
      return new Response(JSON.stringify({
        app: 'team-kanban',
        resource: 'vibe--admin5372--team-kanban',
        db_cluster: 'vibe--admin5372--team-kanban',
        db_instance: 'primary',
        database: 'postgres',
        migrations: [{ filename: '0001_init.sql', sha256: 'abc123' }],
        tables: [{ name: 'cards', rls_enabled: true, rls_forced: true, columns: ['id uuid', 'owner_email text'], indexes: ['cards_pkey'] }],
      }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };

  const client = createPublisherClient({ env, fetchImpl, tokenProvider });
  const status = await client.getStatus();
  assert.equal(status.authOk, true);
  assert.equal(status.whoami.email, 'admin@demir.altostrat.com');
  assert.equal(status.apps.length, 1);
  assert.equal(tokenCalls, 2); // tok-1 got 401 -> refreshed to tok-2, then cached for /v1/apps

  const shared = await client.shareApp('team-kanban', 'team');
  assert.equal(shared.shared_with, 'group:team@demir.altostrat.com');

  const logs = await client.getLogs('team-kanban', 60);
  assert.deepEqual(logs.lines, ['21:55:12 INFO Listening on :8080', '21:55:14 GET / 200']);

  const info = await client.getAppInfo('team-kanban');
  assert.equal(info.ok, true);
  assert.equal(info.db_instance, 'primary');
  assert.equal(info.tables[0].name, 'cards');

  const stopped = await client.unpublishApp('team-kanban');
  assert.equal(stopped.unpublished, true);

  await assert.rejects(() => client.shareApp('../bad', 'team'), /Invalid app name/);
  assert.ok(seen.some((r) => r.url.endsWith('/v1/apps/team-kanban/share') && r.body === '{"share":"team"}'));
});

test('inspectWorkspace detects stack and migrations from file:// URI', (t) => {
  const tmp = makeTempDir();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  writeFileSync(path.join(tmp, 'package.json'), '{}');
  mkdirSync(path.join(tmp, 'migrations'));

  const info = inspectWorkspace(`file://${tmp}`);
  assert.equal(info.detected, true);
  assert.equal(info.name, path.basename(tmp));
  assert.equal(info.stack, 'Node.js');
  assert.equal(info.hasMigrations, true);
  assert.equal(info.hasDockerfile, false);
});

test('standalone server serves index.html and JSON /api/status', async (t) => {
  const tmp = makeTempDir();
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const env = {
    ANTIGRAVITY_GEMINI_DIR: path.join(tmp, 'empty-gemini'),
    ANTIGRAVITY_EXECUTABLE_DATA_DIR: path.join(tmp, 'data'),
  };
  const server = createStandaloneServer({ env, allowLocalHttp: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const pageRes = await fetch(`http://127.0.0.1:${port}/`);
  assert.equal(pageRes.status, 200);
  const html = await pageRes.text();
  assert.match(html, /<script src="\/preload\.js"><\/script>/);
  assert.match(html, /Publish to Team/);
  assert.match(html, /DB & Schema/);
  assert.match(html, /\/api\/apps\/info/);

  const statusRes = await fetch(`http://127.0.0.1:${port}/api/status`, { method: 'POST', body: '{}' });
  assert.equal(statusRes.status, 200);
  const body = await statusRes.json();
  assert.equal(body.ok, true);
  assert.equal(body.configured, false);

  const handlers = createHandlers({ env });
  assert.equal(typeof handlers['/api/apps/info'], 'function');
  const badSave = await handlers['/api/config/save']({ publisherUrl: 'http://evil.example' });
  assert.equal(badSave.ok, false);
  assert.match(badSave.error, /https:\/\//);
});

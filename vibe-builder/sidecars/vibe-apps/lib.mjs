/**
 * Pure zero-dependency helpers for the Vibe Apps Antigravity sidecar.
 *
 * Responsibilities:
 *  - Discover publisher_url from saved sidecar config, $VIBE_PUBLISHER_URL, or
 *    any installed `<org>-vibe-workgroup` plugin/skill.
 *  - Mint Google Cloud identity tokens safely via `execFile('gcloud', ...)`
 *    (never invoking a shell).
 *  - Call `vibe-publisher` endpoints (/v1/whoami, /v1/apps, /share, /logs, /unpublish).
 *  - Inspect top-level files of the open workspace to show a calm readiness hint.
 */

import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, unlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TOKEN_TTL_MS = 30_000;

export function formatLogEntry(entry) {
  if (typeof entry === 'string') return entry;
  if (!entry || typeof entry !== 'object') return String(entry ?? '');
  const rawTime = typeof entry.time === 'string' ? entry.time : '';
  const timeMatch = rawTime.match(/T(\d{2}:\d{2}:\d{2})/);
  const ts = timeMatch ? timeMatch[1] : rawTime;
  const sev = typeof entry.severity === 'string' && entry.severity && entry.severity !== 'DEFAULT'
    ? entry.severity
    : '';
  const text = typeof entry.text === 'string' ? entry.text : JSON.stringify(entry);
  return [ts, sev, text].filter(Boolean).join(' ');
}

export function getDataDir(env = process.env) {
  if (env.ANTIGRAVITY_EXECUTABLE_DATA_DIR) {
    return env.ANTIGRAVITY_EXECUTABLE_DATA_DIR;
  }
  const geminiDir = env.ANTIGRAVITY_GEMINI_DIR || path.join(os.homedir(), '.gemini');
  return path.join(geminiDir, 'antigravity', 'sidecar_data', 'vibe-builder', 'vibe-apps', 'data');
}

export function getConfigPath(env = process.env) {
  return path.join(getDataDir(env), 'config.json');
}

export function validatePublisherUrl(rawUrl, { allowLocalHttp = false } = {}) {
  const trimmed = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new Error('Publisher URL is required.');
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Enter a valid URL (for example, https://vibe-publisher-....a.run.app).');
  }
  const isLocal = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(allowLocalHttp && parsed.protocol === 'http:' && isLocal)) {
    throw new Error('Publisher URL must start with https://.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Publisher URL must not include embedded credentials.');
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

export function parseWorkgroupSkill(markdown) {
  if (!markdown || typeof markdown !== 'string') return null;
  const pick = (key) => {
    const m = markdown.match(new RegExp(`^\\s*${key}:\\s*(.+?)\\s*$`, 'm'));
    return m ? m[1].trim().replace(/^['"]|['"]$/g, '') : '';
  };
  const publisherUrl = pick('publisher_url');
  if (!publisherUrl) return null;
  return {
    publisherUrl: publisherUrl.replace(/\/+$/, ''),
    allowedEmailDomains: pick('allowed_email_domains'),
    teamShare: pick('team_share'),
    buildersGroup: pick('builders_group'),
    adminContact: pick('admin_contact'),
  };
}

export function discoverWorkgroupConfig(env = process.env) {
  const geminiDir = env.ANTIGRAVITY_GEMINI_DIR || path.join(os.homedir(), '.gemini');
  const candidates = [];

  const pluginRoot = path.join(geminiDir, 'config', 'plugins');
  if (existsSync(pluginRoot)) {
    try {
      for (const entry of readdirSync(pluginRoot).sort()) {
        if (!entry.endsWith('-vibe-workgroup')) continue;
        const skillFile = path.join(pluginRoot, entry, 'skills', entry, 'SKILL.md');
        if (existsSync(skillFile)) {
          candidates.push({ name: entry, file: skillFile });
        }
      }
    } catch {
      // ignore unreadable dirs
    }
  }

  for (const skillsRoot of [
    path.join(geminiDir, 'antigravity', 'skills'),
    path.join(geminiDir, 'skills'),
    path.join(geminiDir, 'config', 'skills'),
  ]) {
    if (!existsSync(skillsRoot)) continue;
    try {
      for (const entry of readdirSync(skillsRoot).sort()) {
        if (!entry.endsWith('-vibe-workgroup')) continue;
        const skillFile = path.join(skillsRoot, entry, 'SKILL.md');
        if (existsSync(skillFile)) {
          candidates.push({ name: entry, file: skillFile });
        }
      }
    } catch {
      // ignore unreadable dirs
    }
  }

  for (const candidate of candidates) {
    try {
      const parsed = parseWorkgroupSkill(readFileSync(candidate.file, 'utf8'));
      if (parsed) {
        return { ...parsed, source: `workgroup:${candidate.name}`, workgroupName: candidate.name };
      }
    } catch {
      // continue to next candidate
    }
  }
  return null;
}

export function loadSavedConfig(env = process.env) {
  const cfgPath = getConfigPath(env);
  if (!existsSync(cfgPath)) return null;
  try {
    const raw = JSON.parse(readFileSync(cfgPath, 'utf8'));
    if (raw && typeof raw.publisherUrl === 'string' && raw.publisherUrl.trim()) {
      return { publisherUrl: raw.publisherUrl.trim().replace(/\/+$/, '') };
    }
  } catch {
    // ignore corrupt config
  }
  return null;
}

export function saveConfig(publisherUrl, env = process.env, opts = {}) {
  const normalized = validatePublisherUrl(publisherUrl, opts);
  const cfgPath = getConfigPath(env);
  mkdirSync(path.dirname(cfgPath), { recursive: true });
  writeFileSync(cfgPath, `${JSON.stringify({ publisherUrl: normalized }, null, 2)}\n`, 'utf8');
  return normalized;
}

export function resetSavedConfig(env = process.env) {
  const cfgPath = getConfigPath(env);
  if (existsSync(cfgPath)) {
    unlinkSync(cfgPath);
  }
}

export function resolveConfig(env = process.env) {
  const workgroup = discoverWorkgroupConfig(env);
  const saved = loadSavedConfig(env);
  if (saved?.publisherUrl) {
    return {
      configured: true,
      publisherUrl: saved.publisherUrl,
      configSource: 'saved',
      hasSavedOverride: true,
      workgroup,
    };
  }
  if (env.VIBE_PUBLISHER_URL && env.VIBE_PUBLISHER_URL.trim()) {
    return {
      configured: true,
      publisherUrl: env.VIBE_PUBLISHER_URL.trim().replace(/\/+$/, ''),
      configSource: 'env',
      hasSavedOverride: false,
      workgroup,
    };
  }
  if (workgroup?.publisherUrl) {
    return {
      configured: true,
      publisherUrl: workgroup.publisherUrl,
      configSource: workgroup.source,
      hasSavedOverride: false,
      workgroup,
    };
  }
  return {
    configured: false,
    publisherUrl: '',
    configSource: 'unconfigured',
    hasSavedOverride: false,
    workgroup: null,
  };
}

export function findGcloudBinary(env = process.env) {
  const home = os.homedir();
  const extraPaths = [
    path.join(home, 'google-cloud-sdk', 'bin', 'gcloud'),
    path.join(home, '.local', 'bin', 'gcloud'),
    '/opt/homebrew/bin/gcloud',
    '/opt/homebrew/share/google-cloud-sdk/bin/gcloud',
    '/usr/local/bin/gcloud',
    '/usr/local/share/google-cloud-sdk/bin/gcloud',
    '/usr/bin/gcloud',
  ];
  if (process.platform === 'win32') {
    extraPaths.unshift(
      path.join(env.LOCALAPPDATA || '', 'Google', 'Cloud SDK', 'google-cloud-sdk', 'bin', 'gcloud.cmd'),
    );
  }
  const pathDirs = (env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const candidate = path.join(dir, process.platform === 'win32' ? 'gcloud.cmd' : 'gcloud');
    if (existsSync(candidate)) return candidate;
  }
  for (const candidate of extraPaths) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  return 'gcloud';
}

export function createTokenProvider({ env = process.env, runner = execFileAsync } = {}) {
  let cached = null;
  let cachedAt = 0;

  async function getToken({ forceRefresh = false } = {}) {
    if (!forceRefresh && cached && Date.now() - cachedAt < TOKEN_TTL_MS) {
      return cached;
    }
    const bin = findGcloudBinary(env);
    try {
      const { stdout } = await runner(bin, ['auth', 'print-identity-token'], {
        timeout: 10_000,
        env,
      });
      const token = String(stdout || '').trim();
      if (!token) {
        const err = new Error('Google Cloud sign-in returned an empty token. Sign in with `gcloud auth login`.');
        err.code = 'AUTH_REQUIRED';
        throw err;
      }
      cached = token;
      cachedAt = Date.now();
      return token;
    } catch (rawErr) {
      cached = null;
      cachedAt = 0;
      if (rawErr?.code === 'ENOENT') {
        const err = new Error('Google Cloud CLI (`gcloud`) is not installed yet.');
        err.code = 'GCLOUD_MISSING';
        throw err;
      }
      const stderr = String(rawErr?.stderr || rawErr?.message || '').trim();
      const err = new Error(
        stderr.includes('login') || stderr.includes('credential') || stderr.includes('account')
          ? 'Sign in with your company Google account (`gcloud auth login`) to connect.'
          : `Could not get a Google Cloud identity token: ${stderr || 'unknown error'}`,
      );
      err.code = 'AUTH_REQUIRED';
      throw err;
    }
  }

  function invalidate() {
    cached = null;
    cachedAt = 0;
  }

  return { getToken, invalidate };
}

function extractErrorMessage(payload, fallback) {
  if (!payload || typeof payload !== 'object') return fallback;
  if (typeof payload.error === 'string' && payload.error) return payload.error;
  if (typeof payload.detail === 'string' && payload.detail) return payload.detail;
  if (payload.detail && typeof payload.detail.error === 'string') return payload.detail.error;
  return fallback;
}

export function createPublisherClient({
  env = process.env,
  fetchImpl = globalThis.fetch,
  tokenProvider = createTokenProvider({ env }),
} = {}) {
  async function request(publisherUrl, method, apiPath, body) {
    const base = publisherUrl.replace(/\/+$/, '');
    const run = async (forceRefresh) => {
      const token = await tokenProvider.getToken({ forceRefresh });
      const headers = { Authorization: `Bearer ${token}` };
      const init = { method, headers };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      return fetchImpl(`${base}${apiPath}`, init);
    };

    let res = await run(false);
    if (res.status === 401) {
      tokenProvider.invalidate();
      res = await run(true);
    }

    const text = await res.text();
    let payload = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = null;
    }

    if (!res.ok) {
      const err = new Error(extractErrorMessage(payload, `Publisher request failed (HTTP ${res.status}).`));
      err.httpStatus = res.status;
      err.code = res.status === 401 ? 'AUTH_REQUIRED' : res.status === 403 ? 'FORBIDDEN' : 'API_ERROR';
      throw err;
    }
    return payload;
  }

  async function getStatus() {
    const cfg = resolveConfig(env);
    if (!cfg.configured) {
      return { ok: true, ...cfg, authOk: false, whoami: null, apps: [] };
    }
    try {
      const whoami = await request(cfg.publisherUrl, 'GET', '/v1/whoami');
      const appsRes = await request(cfg.publisherUrl, 'GET', '/v1/apps');
      return {
        ok: true,
        ...cfg,
        authOk: true,
        whoami,
        apps: Array.isArray(appsRes?.apps) ? appsRes.apps : [],
      };
    } catch (err) {
      return {
        ok: true,
        ...cfg,
        authOk: false,
        authCode: err.code || 'API_ERROR',
        error: err.message,
        whoami: null,
        apps: [],
      };
    }
  }

  function assertSlug(app) {
    const slug = String(app || '').trim().toLowerCase();
    if (!APP_SLUG_RE.test(slug)) {
      throw new Error('Invalid app name.');
    }
    return slug;
  }

  async function shareApp(app, shareTarget) {
    const cfg = resolveConfig(env);
    if (!cfg.configured) throw new Error('Configure your Publisher URL first.');
    const slug = assertSlug(app);
    const raw = String(shareTarget || '').trim();
    const share = raw === 'team' ? 'team' : raw.startsWith('user:') ? raw : `user:${raw}`;
    const result = await request(cfg.publisherUrl, 'POST', `/v1/apps/${encodeURIComponent(slug)}/share`, { share });
    return { ok: true, ...result };
  }

  async function getLogs(app, sinceMinutes = 15) {
    const cfg = resolveConfig(env);
    if (!cfg.configured) throw new Error('Configure your Publisher URL first.');
    const slug = assertSlug(app);
    const mins = Math.max(1, Math.min(1440, Number(sinceMinutes) || 15));
    const result = await request(
      cfg.publisherUrl,
      'GET',
      `/v1/apps/${encodeURIComponent(slug)}/logs?since_minutes=${mins}&limit=150`,
    );
    const rawLines = Array.isArray(result?.lines) ? result.lines : [];
    return { ok: true, ...result, lines: rawLines.map(formatLogEntry) };
  }

  async function getAppInfo(app) {
    const cfg = resolveConfig(env);
    if (!cfg.configured) throw new Error('Configure your Publisher URL first.');
    const slug = assertSlug(app);
    const result = await request(cfg.publisherUrl, 'GET', `/v1/apps/${encodeURIComponent(slug)}`);
    return { ok: true, ...result };
  }

  async function unpublishApp(app) {
    const cfg = resolveConfig(env);
    if (!cfg.configured) throw new Error('Configure your Publisher URL first.');
    const slug = assertSlug(app);
    const result = await request(cfg.publisherUrl, 'POST', `/v1/apps/${encodeURIComponent(slug)}/unpublish`, {});
    return { ok: true, ...result };
  }

  return { getStatus, shareApp, getLogs, getAppInfo, unpublishApp };
}

export function inspectWorkspace(workspaceUri) {
  if (!workspaceUri || typeof workspaceUri !== 'string') {
    return { ok: true, detected: false };
  }
  let dirPath = workspaceUri;
  if (workspaceUri.startsWith('file://')) {
    try {
      dirPath = fileURLToPath(workspaceUri);
    } catch {
      return { ok: true, detected: false };
    }
  }
  if (!existsSync(dirPath)) {
    return { ok: true, detected: false };
  }
  let st;
  try {
    st = statSync(dirPath);
  } catch {
    return { ok: true, detected: false };
  }
  if (!st.isDirectory()) {
    return { ok: true, detected: false };
  }
  const has = (rel) => existsSync(path.join(dirPath, rel));
  const stack = has('package.json')
    ? 'Node.js'
    : has('pyproject.toml') || has('requirements.txt')
      ? 'Python'
      : has('go.mod')
        ? 'Go'
        : has('Dockerfile')
          ? 'Container'
          : '';
  const hasMigrations = has('migrations');
  return {
    ok: true,
    detected: true,
    name: path.basename(dirPath),
    path: dirPath,
    stack,
    hasMigrations,
    hasDockerfile: has('Dockerfile'),
  };
}

'use strict';
// Logic with no VS Code dependency, so it can be tested with plain Node.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');

function parseVersion(v) {
  const nums = String(v || '').match(/\d+/g) || [];
  return [0, 1, 2].map(i => parseInt(nums[i] || '0', 10));
}

function compareVersions(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

/** GitHub or GitHub Enterprise Server API location for a release repository URL. */
function apiFor(repoUrl) {
  let u;
  try {
    u = new URL(String(repoUrl || '').trim());
  } catch (e) {
    u = null;
  }
  const parts = u ? u.pathname.split('/').filter(Boolean) : [];
  if (!u || u.protocol !== 'https:' || parts.length < 2) {
    throw new Error(`The release repository must be an https address such as https://github.example.com/org/securecode-guardian (got "${repoUrl}")`);
  }
  const owner = parts[0];
  const name = parts[1].replace(/\.git$/, '');
  let host = u.host.toLowerCase();
  if (host === 'www.github.com') host = 'github.com';
  const api = host === 'github.com' ? 'https://api.github.com' : `https://${host}/api/v3`;
  return { api: `${api}/repos/${owner}/${name}`, host, page: `https://${host}/${owner}/${name}/releases` };
}

function pythonCandidates(platform, configured) {
  const list = [];
  if (configured) list.push([configured]);
  if (platform === 'win32') list.push(['py', '-3'], ['python'], ['python3']);
  else list.push(['python3'], ['python']);
  return list;
}

function readKitVersion(kitDir) {
  try {
    const m = fs.readFileSync(path.join(kitDir, 'engine', '__init__.py'), 'utf8').match(/VERSION = "([^"]+)"/);
    return m ? m[1] : null;
  } catch (e) {
    return null;
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return null;
  }
}

function pickAsset(assets, pattern) {
  return (assets || []).find(a => pattern.test(a.name || '')) || null;
}

/** True when the release publishes no checksum, or the data matches it. */
function digestMatches(buf, digest) {
  if (!digest || !String(digest).startsWith('sha256:')) return true;
  return crypto.createHash('sha256').update(buf).digest('hex') === String(digest).slice(7).toLowerCase();
}

function httpsOnce(url, headers, limit) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers, timeout: 30000 }, res => {
      const chunks = [];
      let size = 0;
      res.on('data', c => {
        size += c.length;
        if (size > limit) {
          req.destroy(new Error(`Download is larger than ${Math.round(limit / 1048576)} MB`));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
  });
}

/**
 * GET with redirects. The token goes only to the host of the first URL: release downloads redirect to a storage
 * host that must not receive it.
 */
async function get(url, { token, accept, limit = 50 * 1048576, version = '0', once = httpsOnce } = {}) {
  const firstHost = new URL(url).host;
  let current = url;
  for (let hop = 0; hop < 6; hop++) {
    const u = new URL(current);
    if (u.protocol !== 'https:') throw new Error(`Refusing a non-https address: ${current}`);
    const headers = { 'User-Agent': `securecode-guardian-vscode/${version}`, Accept: accept || 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28' };
    if (token && u.host === firstHost) headers.Authorization = `Bearer ${token}`;
    const res = await once(current, headers, limit);
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.location) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    if (res.status < 200 || res.status >= 300) {
      const err = new Error(`${u.host} answered HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return res.body;
  }
  throw new Error('Too many redirects');
}

async function latestRelease(apiInfo, token, opts = {}) {
  const body = await get(`${apiInfo.api}/releases/latest`, { ...opts, token, limit: 2 * 1048576 });
  const rel = JSON.parse(body.toString('utf8'));
  return { version: String(rel.tag_name || '').replace(/^v/, ''), page: rel.html_url || apiInfo.page, assets: rel.assets || [] };
}

/** Problems-panel entries from scg-report.json: only open findings that warn, need review or block. */
function findingsToDiagnostics(report) {
  const out = [];
  for (const f of (report && report.findings) || []) {
    const action = (f.policy || {}).action;
    if (f.status !== 'open' || !['block', 'review', 'warn'].includes(action) || !f.file) continue;
    const fix = ((f.remediation || {}).explanation || '').split('\n')[0];
    out.push({
      file: f.file,
      line: Math.max(0, (f.line || 1) - 1),
      column: Math.max(0, (f.column || 1) - 1),
      level: action === 'block' ? 'error' : 'warning',
      id: f.finding_id,
      message: `${f.title} [${action}]` + (fix ? `\nFix: ${fix}` : ''),
    });
  }
  return out;
}

module.exports = {
  parseVersion, compareVersions, apiFor, pythonCandidates, readKitVersion, readJson, pickAsset, digestMatches, get,
  latestRelease, findingsToDiagnostics,
};

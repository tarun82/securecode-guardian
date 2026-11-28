'use strict';
const vscode = require('vscode');
const cp = require('child_process');
const fs = require('fs');
const path = require('path');
const lib = require('./lib');

const DAY = 24 * 3600 * 1000;
let ctx, output, diagnostics, status, pythonCmd;

const cfg = () => vscode.workspace.getConfiguration('securecodeGuardian');
const bundledKit = () => path.join(ctx.extensionPath, 'kit', 'securecode');
const bundledVersion = () => lib.readKitVersion(bundledKit());
const extensionVersion = () => ctx.extension.packageJSON.version;
const projectKit = folder => path.join(folder.uri.fsPath, '.securecode');
const hasKit = folder => fs.existsSync(path.join(projectKit(folder), 'scg.py'));

function log(msg) {
  output.appendLine(msg);
}

function projectFolder() {
  const folders = (vscode.workspace.workspaceFolders || []).filter(f => f.uri.scheme === 'file');
  const editor = vscode.window.activeTextEditor;
  const active = editor && vscode.workspace.getWorkspaceFolder(editor.document.uri);
  const withKit = folders.filter(hasKit);
  if (active && withKit.some(f => f.uri.toString() === active.uri.toString())) return active;
  return withKit[0] || (active && active.uri.scheme === 'file' ? active : folders[0]);
}

function exec(cmd, args, cwd) {
  return new Promise(resolve => {
    cp.execFile(cmd[0], [...cmd.slice(1), ...args], { cwd, windowsHide: true, maxBuffer: 32 * 1048576, encoding: 'utf8' },
      (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr }));
  });
}

async function python() {
  if (pythonCmd) return pythonCmd;
  for (const c of lib.pythonCandidates(process.platform, cfg().get('pythonPath'))) {
    const r = await exec(c, ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)']);
    if (r.code === 0) return (pythonCmd = c);
  }
  throw new Error('Python 3.8 or newer was not found. Install it from https://www.python.org/downloads/ (tick "Add python.exe to PATH") '
    + 'or set securecodeGuardian.pythonPath.');
}

async function scg(script, args, folder, title) {
  const py = await python();
  const run = () => exec(py, [script, ...args, '--repo', folder.uri.fsPath], folder.uri.fsPath);
  const r = title ? await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title }, run) : await run();
  log(`> ${py.join(' ')} ${path.basename(path.dirname(script))}/scg.py ${args.join(' ')}`);
  if (r.stdout) log(r.stdout.trimEnd());
  if (r.stderr) log(r.stderr.trimEnd());
  return r;
}

function needFolder() {
  const f = projectFolder();
  if (!f) vscode.window.showWarningMessage('SecureCode Guardian: open a project folder first.');
  return f;
}

async function installProject() {
  const folder = needFolder();
  if (!folder) return;
  const r = await scg(path.join(bundledKit(), 'scg.py'), ['install', '--copy-kit', '--ignore-files'], folder,
    `Installing SecureCode Guardian ${bundledVersion()}...`);
  return finishInstall(r, folder, `SecureCode Guardian ${bundledVersion()} installed. Commit .securecode/ and the IDE files so your team gets it.`,
    () => scg(path.join(bundledKit(), 'scg.py'), ['install', '--copy-kit', '--ignore-files', '--force'], folder, 'Installing...'));
}

async function updateProject() {
  const folder = needFolder();
  if (!folder) return;
  if (!hasKit(folder)) return installProject();
  const script = path.join(projectKit(folder), 'scg.py');
  const args = ['update', '--from', bundledKit()];
  const r = await scg(script, args, folder, `Updating SecureCode Guardian to ${bundledVersion()}...`);
  return finishInstall(r, folder, `Project updated to SecureCode Guardian ${bundledVersion()}. Commit the changes so your team gets them.`,
    () => scg(script, [...args, '--force'], folder, 'Updating...'));
}

async function finishInstall(r, folder, okMessage, forced) {
  if (r.code === 0) {
    refreshStatus();
    vscode.window.showInformationMessage(okMessage);
    return true;
  }
  if (r.code === 3) {
    const pick = await vscode.window.showWarningMessage(
      'Someone changed files in .securecode/ that this update would replace. Move those changes into .securecode/local/, '
      + 'or continue and keep a copy in .securecode/backup/.', 'Show files', 'Continue (keep a backup)');
    if (pick === 'Show files') output.show(true);
    if (pick === 'Continue (keep a backup)') return finishInstall(await forced(), folder, okMessage, forced);
    return false;
  }
  output.show(true);
  vscode.window.showErrorMessage('SecureCode Guardian could not finish. See the output panel for details.');
  return false;
}

async function hookInstalled(folder) {
  const r = await exec(['git'], ['rev-parse', '--git-path', 'hooks/pre-commit'], folder.uri.fsPath);
  if (r.code !== 0) return null;
  const hook = path.resolve(folder.uri.fsPath, r.stdout.trim());
  try {
    return fs.readFileSync(hook, 'utf8').includes('SecureCode Guardian');
  } catch (e) {
    return false;
  }
}

async function enableHook() {
  const folder = needFolder();
  if (!folder || !hasKit(folder)) {
    vscode.window.showWarningMessage('SecureCode Guardian is not installed in this project yet. Run "SecureCode: Install into This Project".');
    return;
  }
  const r = await scg(path.join(projectKit(folder), 'scg.py'), ['install', '--no-ide'], folder, 'Enabling the commit check...');
  if (r.code === 0) vscode.window.showInformationMessage('Commit check enabled for this clone.');
  else output.show(true);
}

const SCOPE_OPTIONS = [
  { id: 'internal-proto', label: 'Internal Prototype', description: 'Just me or my team' },
  { id: 'internal-store', label: 'Internal Store', description: 'Shared internally in the company' },
  { id: 'limited-partner', label: 'Limited Partner', description: 'Shared with external partners' },
  { id: 'customer', label: 'Customer', description: 'Customer-facing' },
  { id: 'open-source', label: 'Open Source', description: 'Publicly available' },
];

const SCAN_OPTIONS = [
  { id: 'changed', label: 'My changes (full checks)', detail: 'Changed files, all checks for this tier', args: ['scan', '--changed'] },
  { id: 'secrets', label: 'Secrets & credentials only', detail: 'Hard-coded keys, tokens, passwords', args: ['scan', '--changed', '--only', 'secrets'] },
  { id: 'api', label: 'APIs & web security', detail: 'SSRF, API auth, injection', args: ['scan', '--changed', '--only', 'api', 'web', 'injection'] },
  { id: 'auth', label: 'Authentication & authorization', detail: 'Login, JWT, RBAC', args: ['scan', '--changed', '--only', 'auth'] },
  { id: 'deps', label: 'Dependencies & licences', detail: 'Typosquats, malware, pinning, licences', args: ['scan', '--changed', '--only', 'deps', 'license'] },
  { id: 'mcp', label: 'MCP / agent tools', detail: 'MCP, tool permissions, prompt injection', args: ['scan', '--changed', '--only', 'mcp', 'agent', 'prompt-injection'] },
  { id: 'extensions', label: 'Installed IDE extensions', detail: 'Permissions, data flows, publisher trust', args: ['extensions'] },
  { id: 'all', label: 'Whole project (full audit)', detail: 'Every file', args: ['scan', '--all'] },
];

function matchOption(pick, options) {
  if (!pick) return undefined;
  // Cursor's quick-pick can drop custom fields (id, args). Always resolve from the label.
  return options.find(o => pick.id && o.id === pick.id) || options.find(o => o.label === pick.label);
}

function choose(items, title, placeHolder) {
  if (typeof vscode.window.createQuickPick !== 'function') {
    return vscode.window.showQuickPick(items, { title, placeHolder, ignoreFocusOut: true });
  }
  return new Promise(resolve => {
    const qp = vscode.window.createQuickPick();
    qp.title = title;
    qp.placeholder = placeHolder;
    qp.ignoreFocusOut = true;
    qp.matchOnDetail = true;
    qp.items = items;
    let settled = false;
    const finish = (item) => {
      if (settled) return;
      settled = true;
      try { qp.hide(); } catch (_) { /* already hidden */ }
      try { qp.dispose(); } catch (_) { /* already disposed */ }
      resolve(item);
    };
    qp.onDidAccept(() => finish(qp.selectedItems && qp.selectedItems[0]));
    qp.onDidHide(() => finish(undefined));
    qp.show();
  });
}

function writeReviewResult(folder, payload) {
  try {
    const dir = path.join(projectKit(folder), 'out');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'review-result.json'), JSON.stringify(payload));
  } catch (e) {
    log(`Could not write review result: ${e.message}`);
  }
}

async function setScope(folder) {
  folder = folder || needFolder();
  if (!folder || !hasKit(folder)) {
    vscode.window.showWarningMessage('Install SecureCode Guardian into this project first.');
    return false;
  }
  const saved = (lib.readJson(path.join(projectKit(folder), 'config.json')) || {}).consumption_scope;
  const picked = await choose(
    SCOPE_OPTIONS.map(o => ({
      label: o.label,
      description: o.id === saved ? `${o.description} — currently saved` : o.description,
      id: o.id,
    })),
    'Where will this be used?', 'Choose one — Internal Store, Limited Partner, Customer, and the rest');
  const pick = matchOption(picked, SCOPE_OPTIONS);
  if (!pick) return false;
  const r = await scg(path.join(projectKit(folder), 'scg.py'),
    ['context', '--set', `consumption_scope=${pick.id}`], folder, 'Saving scope...');
  if (r.code !== 0) {
    output.show(true);
    return false;
  }
  vscode.window.showInformationMessage(`SecureCode: scope set to ${pick.id}.`);
  return true;
}

async function ensureScope(folder) {
  const cfg = lib.readJson(path.join(projectKit(folder), 'config.json')) || {};
  if (cfg.consumption_scope && cfg.consumption_scope !== 'auto') return true;
  // Mandatory: do not scan until the user picks a scope in this IDE session.
  return setScope(folder);
}

function kitIsStale(folder) {
  const dest = projectKit(folder);
  const pv = lib.readKitVersion(dest);
  const bv = bundledVersion();
  if (pv && lib.compareVersions(bv, pv) > 0) return true;
  // Same version can still be an old copy (e.g. overwritten 1.0.0 release); detect missing modules.
  return !fs.existsSync(path.join(dest, 'engine', 'report_html.py'))
    || !fs.existsSync(path.join(dest, 'engine', 'questions.py'));
}

async function ensureFreshKit(folder) {
  if (!kitIsStale(folder)) return true;
  const bv = bundledVersion();
  const pick = await vscode.window.showWarningMessage(
    `This project's SecureCode kit is out of date (extension has ${bv}). Update the project before scanning.`,
    'Update project');
  if (pick !== 'Update project') return false;
  return updateProject();
}

/** Native IDE QuickPicks — model-agnostic (Cursor Auto/Grok/Composer, VS Code Copilot, etc.). */
async function scanMenu(opts = {}) {
  const aiHandoff = !!(opts && opts.aiHandoff);
  const folder = needFolder();
  if (!folder) return;
  if (!hasKit(folder)) {
    const pick = await vscode.window.showInformationMessage('SecureCode Guardian is not installed in this project.', 'Install');
    if (pick === 'Install' && await installProject()) return scanMenu(opts);
    return;
  }
  if (!(await ensureFreshKit(folder))) {
    if (aiHandoff) writeReviewResult(folder, { status: 'cancelled', reason: 'kit-not-updated' });
    return;
  }
  const picked = await choose(
    SCAN_OPTIONS.map(o => ({ label: o.label, detail: o.detail, id: o.id })),
    'What do you want to check?', 'Choose one — the scan starts after this');
  const pick = matchOption(picked, SCAN_OPTIONS);
  if (!pick) {
    if (aiHandoff) writeReviewResult(folder, { status: 'cancelled' });
    return;
  }
  // Always ask. A previously saved Internal Store must not be assumed for this review.
  if (!(await setScope(folder))) {
    if (aiHandoff) writeReviewResult(folder, { status: 'cancelled', reason: 'scope-not-set' });
    return;
  }
  if (pick.id === 'extensions') {
    const ran = await checkExtensions(true);
    if (aiHandoff) writeReviewResult(folder, ran ? { status: 'ok', focus: 'extensions' } : { status: 'cancelled' });
    return;
  }
  return scan(pick.args, true, { aiHandoff, focusId: pick.id });
}

async function securityReview() {
  // Canonical entry point: QuickPicks first, then scan, then optional AI follow-up prompt.
  return scanMenu({ aiHandoff: true });
}

function aiFollowUpPrompt(folder, focusId) {
  const scope = (lib.readJson(path.join(projectKit(folder), 'config.json')) || {}).consumption_scope || 'set';
  return [
    'SecureCode Guardian AI follow-up (pickers already answered in the IDE — do not ask again).',
    `scan_focus=${focusId || 'changed'}`,
    `consumption_scope=${scope}`,
    'Read only .securecode/out/scg-brief.md. Load only agents listed there.',
    'Write .securecode/out/ai-findings.json, run: python .securecode/scg.py merge',
    'Summarize blocking findings and open .securecode/out/scg-report.html.',
    'Do not call AskQuestion. Do not paste option menus. Do not re-run a full scan unless a fix needs verification.',
  ].join('\n');
}

async function offerAiHandoff(folder, focusId) {
  const prompt = aiFollowUpPrompt(folder, focusId);
  try { await vscode.env.clipboard.writeText(prompt); } catch (_) { /* clipboard may be unavailable in tests */ }
  const pick = await vscode.window.showInformationMessage(
    'Scan finished. For AI review, paste the clipboard prompt into chat (answers already included — any model).',
    'Open report', 'Copy AI prompt again');
  if (pick === 'Open report') openReport();
  if (pick === 'Copy AI prompt again') {
    try { await vscode.env.clipboard.writeText(prompt); } catch (_) {}
    vscode.window.showInformationMessage('AI follow-up prompt copied.');
  }
  // Best-effort open chat with the prompt prefilled (Cursor / VS Code Copilot); ignore if unsupported.
  for (const args of [
    ['workbench.action.chat.open', { query: prompt }],
    ['workbench.action.chat.open', prompt],
  ]) {
    try {
      await vscode.commands.executeCommand(args[0], args[1]);
      break;
    } catch (_) { /* not available in this host */ }
  }
}

async function scan(args, primed, opts = {}) {
  const folder = needFolder();
  if (!folder) return;
  if (!hasKit(folder)) {
    const pick = await vscode.window.showInformationMessage('SecureCode Guardian is not installed in this project.', 'Install');
    if (pick === 'Install' && await installProject()) return scan(args);
    return;
  }
  if (!primed) {
    if (!(await ensureFreshKit(folder))) return;
    if (!(await ensureScope(folder))) return;
  }
  const argv = Array.isArray(args) ? args.slice() : ['scan', args];
  // Copy before adding --brief so shared SCAN_OPTIONS arrays are not mutated for the next run.
  if (opts.aiHandoff && argv[0] === 'scan' && !argv.includes('--brief')) argv.push('--brief');
  const title = argv.includes('--all') ? 'Scanning the whole project...'
    : argv.includes('--only') ? `Scanning (${argv.slice(argv.indexOf('--only') + 1).join(', ')})...`
      : 'Scanning changed files...';
  const r = await scg(path.join(projectKit(folder), 'scg.py'), argv, folder, title);
  if (argv[0] === 'extensions') {
    const pick = await vscode.window.showInformationMessage('Extension check finished. See the output panel.', 'Open output');
    if (pick) output.show(true);
    return;
  }
  const report = lib.readJson(path.join(projectKit(folder), 'out', 'scg-report.json'));
  if (!report || !report.decision) {
    if (opts.aiHandoff) writeReviewResult(folder, { status: 'error', focus: opts.focusId || '' });
    output.show(true);
    vscode.window.showErrorMessage('The scan did not produce a report. See the output panel.');
    return;
  }
  showDiagnostics(folder, report);
  const d = report.decision;
  const text = {
    PASS: 'SecureCode: no issues found.',
    PASS_WITH_WARNINGS: 'SecureCode: commit allowed, with suggestions (see Problems).',
    SECURITY_REVIEW_REQUIRED: 'SecureCode: commit allowed; a security review is needed before release (see Problems).',
    BLOCK_COMMIT: `SecureCode: commit would be blocked: ${(d.blocking_findings || []).length} blocking finding(s) (see Problems).`,
  }[d.outcome] || `SecureCode: ${d.outcome}`;
  if (opts.aiHandoff) {
    writeReviewResult(folder, {
      status: 'ok', focus: opts.focusId || 'changed',
      scope: (lib.readJson(path.join(projectKit(folder), 'config.json')) || {}).consumption_scope || '',
      outcome: d.outcome,
    });
    const show = d.outcome === 'BLOCK_COMMIT' ? vscode.window.showErrorMessage : d.outcome === 'PASS'
      ? vscode.window.showInformationMessage : vscode.window.showWarningMessage;
    await show(text);
    await offerAiHandoff(folder, opts.focusId);
  } else {
    const show = d.outcome === 'BLOCK_COMMIT' ? vscode.window.showErrorMessage : d.outcome === 'PASS'
      ? vscode.window.showInformationMessage : vscode.window.showWarningMessage;
    const pick = await show(text, 'Open report');
    if (pick === 'Open report') openReport();
  }
  if (r.code !== 0) log(`scan exit code ${r.code}`);
}

async function checkExtensions(primed) {
  const folder = needFolder();
  if (!folder) return false;
  if (!hasKit(folder)) {
    const pick = await vscode.window.showInformationMessage('SecureCode Guardian is not installed in this project.', 'Install');
    if (pick === 'Install' && await installProject()) return checkExtensions();
    return false;
  }
  if (!primed) {
    if (!(await ensureFreshKit(folder))) return false;
    if (!(await ensureScope(folder))) return false;
  }
  const onlinePick = await choose(
    [{ label: 'Offline (local code only)', id: 'offline' },
     { label: 'Online (publisher trust, downloads, ratings)', id: 'online', detail: 'Sends extension IDs to marketplaces' }],
    'Check installed IDE extensions', 'Choose one');
  const online = matchOption(onlinePick, [
    { id: 'offline', label: 'Offline (local code only)' },
    { id: 'online', label: 'Online (publisher trust, downloads, ratings)' },
  ]);
  if (!online) return false;
  const args = ['extensions'].concat(online.id === 'online' ? ['--online'] : []);
  await scg(path.join(projectKit(folder), 'scg.py'), args, folder, 'Checking extensions...');
  const html = path.join(projectKit(folder), 'out', 'scg-extensions.html');
  const pick = await vscode.window.showInformationMessage('Extension check finished.', 'Open report', 'Show output');
  if (pick === 'Open report' && fs.existsSync(html)) vscode.env.openExternal(vscode.Uri.file(html));
  if (pick === 'Show output') output.show(true);
  return true;
}

function showDiagnostics(folder, report) {
  diagnostics.clear();
  const byFile = new Map();
  for (const f of lib.findingsToDiagnostics(report)) {
    const range = new vscode.Range(f.line, f.column, f.line, Number.MAX_SAFE_INTEGER);
    const diag = new vscode.Diagnostic(range, f.message,
      f.level === 'error' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning);
    diag.source = 'SecureCode';
    diag.code = f.id;
    const key = path.join(folder.uri.fsPath, f.file);
    byFile.set(key, [...(byFile.get(key) || []), diag]);
  }
  for (const [file, list] of byFile) diagnostics.set(vscode.Uri.file(file), list);
}

function openReport() {
  const folder = needFolder();
  if (!folder) return;
  const html = path.join(projectKit(folder), 'out', 'scg-report.html');
  if (fs.existsSync(html)) vscode.env.openExternal(vscode.Uri.file(html));
  else vscode.window.showInformationMessage('No report yet. Run "SecureCode: Scan Changed Files" first.');
}

// ---- extension self-update from the release repository ----

function releaseRepo() {
  return cfg().get('updateRepo') || (lib.readJson(path.join(bundledKit(), 'config.json')) || {}).update_repo || '';
}

async function token(host, interactive) {
  const saved = await ctx.secrets.get(`token:${host}`);
  if (saved) return saved;
  const provider = host === 'github.com' ? 'github' : 'github-enterprise';
  try {
    const opts = interactive ? { createIfNone: true } : { silent: true };
    const session = await vscode.authentication.getSession(provider, ['repo'], opts);
    if (session) return session.accessToken;
  } catch (e) {
    log(`GitHub sign-in not available for ${host}: ${e.message}`);
  }
  return undefined;
}

async function setToken() {
  const repo = releaseRepo();
  let host;
  try {
    host = lib.apiFor(repo).host;
  } catch (e) {
    vscode.window.showWarningMessage('Set securecodeGuardian.updateRepo to your release repository first.');
    return;
  }
  const value = await vscode.window.showInputBox({ prompt: `Token that can read ${repo} (stored in the IDE's secret storage)`, password: true,
    ignoreFocusOut: true });
  if (value === undefined) return;
  if (value) await ctx.secrets.store(`token:${host}`, value.trim());
  else await ctx.secrets.delete(`token:${host}`);
  vscode.window.showInformationMessage(value ? 'Token saved.' : 'Token removed.');
}

async function checkForUpdates(manual) {
  const repo = releaseRepo();
  if (!repo) {
    if (manual) vscode.window.showWarningMessage('No release repository is set. Add it in Settings: SecureCode Guardian > Update Repo.');
    return;
  }
  if (!manual && Date.now() - ctx.globalState.get('lastUpdateCheck', 0) < DAY) return;
  let info;
  try {
    info = lib.apiFor(repo);
  } catch (e) {
    if (manual) vscode.window.showErrorMessage(e.message);
    return;
  }
  let rel;
  try {
    rel = await lib.latestRelease(info, await token(info.host, false), { version: extensionVersion() });
  } catch (e) {
    log(`Update check failed: ${e.message}`);
    if (manual && [401, 403, 404].includes(e.status)) return askForAccess(info);
    if (manual) vscode.window.showErrorMessage(`SecureCode Guardian could not check for updates: ${e.message}`);
    return;
  }
  await ctx.globalState.update('lastUpdateCheck', Date.now());
  const current = extensionVersion();
  if (lib.compareVersions(rel.version, current) <= 0) {
    if (manual) vscode.window.showInformationMessage(`SecureCode Guardian ${current} is the latest version.`);
    return;
  }
  if (!manual && ctx.globalState.get('skippedVersion') === rel.version) return;
  const asset = lib.pickAsset(rel.assets, /\.vsix$/i);
  const actions = asset ? ['Install update', 'Release notes', 'Skip this version'] : ['Release notes', 'Skip this version'];
  const pick = await vscode.window.showInformationMessage(`SecureCode Guardian ${rel.version} is available (you have ${current}).`, ...actions);
  if (pick === 'Release notes') vscode.env.openExternal(vscode.Uri.parse(rel.page));
  if (pick === 'Skip this version') await ctx.globalState.update('skippedVersion', rel.version);
  if (pick === 'Install update') await installUpdate(info, rel, asset);
}

async function askForAccess(info) {
  const pick = await vscode.window.showWarningMessage(
    `Cannot read releases from ${info.host}. The repository is internal, so sign in or give the extension a token.`,
    'Sign in with GitHub', 'Enter token', 'Open release page');
  if (pick === 'Sign in with GitHub' && await token(info.host, true)) return checkForUpdates(true);
  if (pick === 'Enter token') {
    await setToken();
    return checkForUpdates(true);
  }
  if (pick === 'Open release page') vscode.env.openExternal(vscode.Uri.parse(info.page));
}

async function installUpdate(info, rel, asset) {
  try {
    const file = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification,
      title: `Downloading SecureCode Guardian ${rel.version}...` }, async () => {
      const data = await lib.get(asset.url, { token: await token(info.host, false), accept: 'application/octet-stream',
        version: extensionVersion() });
      if (!lib.digestMatches(data, asset.digest)) throw new Error('the download does not match the checksum published with the release');
      const dir = ctx.globalStorageUri.fsPath;
      fs.mkdirSync(dir, { recursive: true });
      const p = path.join(dir, `securecode-guardian-${rel.version}.vsix`);
      fs.writeFileSync(p, data);
      return p;
    });
    await vscode.commands.executeCommand('workbench.extensions.installExtension', vscode.Uri.file(file));
    const pick = await vscode.window.showInformationMessage(
      `SecureCode Guardian ${rel.version} installed. Reload the window to start using it.`, 'Reload now');
    if (pick === 'Reload now') vscode.commands.executeCommand('workbench.action.reloadWindow');
  } catch (e) {
    log(`Update failed: ${e.message}`);
    const pick = await vscode.window.showErrorMessage(`SecureCode Guardian update failed: ${e.message}`, 'Open release page');
    if (pick) vscode.env.openExternal(vscode.Uri.parse(rel.page));
  }
}

// ---- project checks on startup ----

function refreshStatus() {
  const folder = projectFolder();
  const pv = folder && hasKit(folder) ? lib.readKitVersion(projectKit(folder)) : null;
  const bv = bundledVersion();
  const behind = folder && hasKit(folder) && kitIsStale(folder);
  status.text = behind ? '$(shield) SecureCode $(arrow-up)' : '$(shield) SecureCode';
  status.tooltip = pv ? `Project: ${pv}${behind ? ` (update to ${bv} available)` : ''}. Click to choose a scan.`
    : 'SecureCode Guardian is not installed in this project. Click to install.';
  status.command = pv ? 'securecode.securityReview' : 'securecode.installProject';
  status.show();
}

async function projectChecks() {
  const folder = projectFolder();
  refreshStatus();
  if (!folder || !hasKit(folder)) return;
  const pv = lib.readKitVersion(projectKit(folder));
  const bv = bundledVersion();
  if (cfg().get('promptProjectUpdate') && kitIsStale(folder) && ctx.workspaceState.get('dismissedProjectUpdate') !== bv) {
    const pick = await vscode.window.showInformationMessage(
      `This project's SecureCode kit needs updating (extension ${bv}, project ${pv || '?'}).`, 'Update project', 'Not now');
    if (pick === 'Update project') await updateProject();
    if (pick === 'Not now') await ctx.workspaceState.update('dismissedProjectUpdate', bv);
  }
  if (cfg().get('promptCommitCheck') && await hookInstalled(folder) === false && !ctx.workspaceState.get('dismissedHook')) {
    const pick = await vscode.window.showInformationMessage(
      'The SecureCode commit check is not enabled in this copy of the project (git hooks are not shared by cloning).', 'Enable', 'Not now');
    if (pick === 'Enable') await enableHook();
    if (pick === 'Not now') await ctx.workspaceState.update('dismissedHook', true);
  }
}

function watchReviewRequests() {
  // /security-review in agent chat cannot draw UI. The skill runs `scg.py request-review`,
  // which writes this file; the extension (any model) then opens native QuickPicks.
  let busy = false;
  const watcher = vscode.workspace.createFileSystemWatcher('**/.securecode/out/request-review.json');
  const open = async (uri) => {
    if (busy || !uri || uri.scheme !== 'file') return;
    busy = true;
    try {
      await vscode.commands.executeCommand('securecode.securityReview');
    } catch (e) {
      log(e.stack || e.message);
      vscode.window.showErrorMessage(`SecureCode Guardian: ${e.message}`);
    } finally {
      busy = false;
      try { fs.unlinkSync(uri.fsPath); } catch (_) { /* already gone */ }
    }
  };
  watcher.onDidCreate(open);
  watcher.onDidChange(open);
  return watcher;
}

function activate(context) {
  ctx = context;
  output = vscode.window.createOutputChannel('SecureCode Guardian');
  diagnostics = vscode.languages.createDiagnosticCollection('securecode');
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  const commands = {
    'securecode.installProject': installProject,
    'securecode.updateProject': updateProject,
    'securecode.enableCommitCheck': enableHook,
    'securecode.securityReview': securityReview,
    'securecode.scanMenu': () => scanMenu({ aiHandoff: false }),
    'securecode.scanChanges': () => scan(['scan', '--changed']),
    'securecode.scanAll': () => scan(['scan', '--all']),
    'securecode.scanSecrets': () => scan(['scan', '--changed', '--only', 'secrets']),
    'securecode.scanApis': () => scan(['scan', '--changed', '--only', 'api', 'web', 'injection']),
    'securecode.scanAuth': () => scan(['scan', '--changed', '--only', 'auth']),
    'securecode.scanDeps': () => scan(['scan', '--changed', '--only', 'deps', 'license']),
    'securecode.scanMcp': () => scan(['scan', '--changed', '--only', 'mcp', 'agent', 'prompt-injection']),
    'securecode.checkExtensions': checkExtensions,
    'securecode.setScope': () => setScope(),
    'securecode.openReport': openReport,
    'securecode.checkForUpdates': () => checkForUpdates(true),
    'securecode.setToken': setToken,
  };
  for (const [id, fn] of Object.entries(commands)) {
    context.subscriptions.push(vscode.commands.registerCommand(id, async () => {
      try {
        return await fn();
      } catch (e) {
        log(e.stack || e.message);
        vscode.window.showErrorMessage(`SecureCode Guardian: ${e.message}`);
      }
    }));
  }
  context.subscriptions.push(output, diagnostics, status,
    vscode.workspace.onDidChangeWorkspaceFolders(refreshStatus),
    watchReviewRequests());
  const startup = Promise.all([
    projectChecks(),
    cfg().get('checkForUpdates') ? checkForUpdates(false) : null,
  ]).catch(e => log(`Startup checks failed: ${e.message}`));
  return { startup };
}

function deactivate() {}

module.exports = { activate, deactivate };

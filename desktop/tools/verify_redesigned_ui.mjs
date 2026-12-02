#!/usr/bin/env node
// Reusable visual verifier for the redesigned Mobile Release Kit desktop shell.
//
// It starts the real Vite application on an ephemeral loopback port, opens an
// installed Brave or Microsoft Edge build through the Chrome DevTools Protocol,
// injects a closed synthetic Tauri read bridge, and exercises the requested
// screens, themes, window sizes, keyboard entry, sidebar collapse, overflow,
// console/page errors, and computed colours.
//
// This checkout may predate the redesign. Missing routes, headings, the Store
// Console, theme controls, or collapse controls are recorded as failures and
// the process exits nonzero. A JSON contract can describe a newer integrated
// UI without editing production files:
//
//   node desktop/tools/verify_redesigned_ui.mjs --contract ./ui-contract.json
//
// Contract shape:
//   { "screens": [ { "id": "overview", "label": "Overview",
//                    "aliases": ["Overview", "Home"], "heading": "overview|your app" } ] }
//
// No credentials, Store accounts, project files, native processes, or network
// services are read. The synthetic bridge refuses writes and unknown commands.

import { execFileSync, spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { createServer as createProbeServer } from 'node:net';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  createSyntheticBridgeSource,
  createSyntheticReadFixtures,
  SYNTHETIC_PROJECT,
} from './synthetic_tauri_read_fixtures.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DESKTOP_ROOT = path.resolve(HERE, '..');

const DEFAULT_SIZES = ['1440x900', '1280x800', '1024x700'];
const DEFAULT_THEMES = ['light', 'dark'];
const DEFAULT_SCREENS = [
  { id: 'overview', label: 'Overview', aliases: ['Overview', 'Dashboard', 'Home'], heading: 'overview|your app|get your app ready|welcome' },
  { id: 'releases', label: 'Build & release', aliases: ['Build & release', 'Build and release', 'Releases', 'Release'], heading: 'build\\s*(and|&)\\s*release|build and release|releases?' },
  { id: 'metadata', label: 'Store listing', aliases: ['Store listing', 'Store text', 'Metadata', 'Listing'], heading: 'store listing|write your store listing|listing' },
  { id: 'credentials', label: 'Signing & accounts', aliases: ['Signing & accounts', 'Signing and accounts', 'Credentials', 'Signing'], heading: 'signing|store accounts|credentials' },
  { id: 'settings', label: 'Project settings', aliases: ['Project settings', 'Settings'], heading: 'project settings|set up your project|settings' },
  { id: 'environment', label: 'Build tools', aliases: ['Build tools', 'Environment', 'Tools'], heading: 'build tools|check your build tools|environment' },
  { id: 'github', label: 'GitHub', aliases: ['GitHub', 'Github'], heading: 'github' },
  { id: 'artifacts', label: 'Build files', aliases: ['Build files', 'Artifacts', 'Inspect a build'], heading: 'build files|inspect a build|artifacts?' },
  { id: 'recovery', label: 'Recover work', aliases: ['Recover work', 'Recovery', 'Recover'], heading: 'recover work|recovery|interrupted' },
  { id: 'automation', label: 'Automation', aliases: ['Automation', 'Command-line tool', 'CLI'], heading: 'automation|command-line tool' },
  { id: 'store-console', label: 'Store Console', aliases: ['Store Console', 'Store console', 'Console', 'Store'], heading: 'store\\s*console', requiredStoreConsole: true },
];
const BROWSERS = [
  { id: 'brave', name: 'Brave Browser', executable: '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser' },
  { id: 'edge', name: 'Microsoft Edge', executable: '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge' },
];
const PNG_WIDTH_DEFAULT = 720;
const CDP_TIMEOUT_MS = 30_000;

function usage() {
  return `Usage: node desktop/tools/verify_redesigned_ui.mjs [options]

Options:
  --root <dir>              Desktop app root (default: ${DESKTOP_ROOT})
  --url <url>               Use an existing loopback server instead of Vite
  --port <number>           Preferred loopback port (default: ephemeral)
  --browser auto|brave|edge Use an installed browser (default: auto)
  --browser-path <path>     Explicit browser executable or .app path
  --bridge preview|native   Fixture mode (default: preview)
  --sizes <a,b>             Window sizes (default: ${DEFAULT_SIZES.join(',')})
  --themes <a,b>            Themes to verify (default: light,dark)
  --screens <a,b>           Screen ids to verify (default: contract screens)
  --contract <json>         External screen contract
  --fixture <json>          Additional native bridge read responses
  --seed-project            Load the synthetic project (preview default)
  --no-seed-project         Do not load a synthetic project
  --png-dir <dir>           Write compact PNG captures here
  --png-mode all|failures   Which combinations to capture (default: all)
  --png-max-width <px>      Compact PNG width limit (default: ${PNG_WIDTH_DEFAULT})
  --png-max-height <px>     Optional compact PNG height limit (default: viewport)
  --report <json>           Write a machine-readable report
  --cache-dir <dir>         Vite cache directory (default: temporary)
  --json                    Print only the JSON report
  --timeout <ms>            Per page-ready timeout (default: 30000)
  --help                    Show this help

Exit codes: 0 all checks passed, 1 coverage/quality failure, 2 setup failure.`;
}

function parseArgs(argv) {
  const options = {
    root: DESKTOP_ROOT, url: null, port: 0, browser: 'auto', browserPath: null, bridge: 'preview',
    sizes: DEFAULT_SIZES.join(','), themes: DEFAULT_THEMES.join(','), screens: null,
    contract: null, fixture: null, seedProject: null, pngDir: null, pngMode: 'all',
    pngMaxWidth: PNG_WIDTH_DEFAULT, pngMaxHeight: null, report: null, cacheDir: null, json: false,
    timeout: 30_000, help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    if (!raw.startsWith('--')) throw new Error(`Unknown argument: ${raw}`);
    const [flag, inline] = raw.split('=', 2);
    const value = () => {
      if (inline !== undefined) return inline;
      index += 1;
      if (index >= argv.length) throw new Error(`Missing value for ${flag}`);
      return argv[index];
    };
    switch (flag) {
      case '--root': options.root = path.resolve(value()); break;
      case '--url': options.url = value(); break;
      case '--port': options.port = Number(value()); break;
      case '--browser': options.browser = value(); break;
      case '--browser-path': options.browserPath = value(); break;
      case '--bridge': options.bridge = value(); break;
      case '--sizes': options.sizes = value(); break;
      case '--themes': options.themes = value(); break;
      case '--screens': options.screens = value(); break;
      case '--contract': options.contract = path.resolve(value()); break;
      case '--fixture': options.fixture = path.resolve(value()); break;
      case '--seed-project': options.seedProject = true; break;
      case '--no-seed-project': options.seedProject = false; break;
      case '--png-dir': options.pngDir = path.resolve(value()); break;
      case '--png-mode': options.pngMode = value(); break;
      case '--png-max-width': options.pngMaxWidth = Number(value()); break;
      case '--png-max-height': options.pngMaxHeight = Number(value()); break;
      case '--report': options.report = path.resolve(value()); break;
      case '--cache-dir': options.cacheDir = path.resolve(value()); break;
      case '--json': options.json = true; break;
      case '--timeout': options.timeout = Number(value()); break;
      case '--help': options.help = true; break;
      default: throw new Error(`Unknown option: ${flag}`);
    }
  }
  if (!['auto', 'brave', 'edge'].includes(options.browser) && !options.browserPath) {
    throw new Error('--browser must be auto, brave, or edge (or use --browser-path).');
  }
  if (!['preview', 'native'].includes(options.bridge)) throw new Error('--bridge must be preview or native.');
  if (options.seedProject === null) options.seedProject = options.bridge === 'preview';
  if (options.fixture && options.bridge !== 'native') throw new Error('--fixture is only accepted with --bridge native.');
  if (!['all', 'failures'].includes(options.pngMode)) throw new Error('--png-mode must be all or failures.');
  if (!Number.isFinite(options.timeout) || options.timeout < 5_000) throw new Error('--timeout must be at least 5000 ms.');
  if (!Number.isFinite(options.pngMaxWidth) || options.pngMaxWidth < 160) throw new Error('--png-max-width must be at least 160.');
  if (options.pngMaxHeight !== null && (!Number.isFinite(options.pngMaxHeight) || options.pngMaxHeight < 160)) throw new Error('--png-max-height must be at least 160.');
  return options;
}

function parseSizes(value) {
  const sizes = value.split(',').map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    const match = /^(\d+)x(\d+)$/i.exec(entry);
    if (!match) throw new Error(`Invalid size: ${entry} (expected WIDTHxHEIGHT)`);
    const width = Number(match[1]);
    const height = Number(match[2]);
    if (width < 320 || height < 300) throw new Error(`Size too small: ${entry}`);
    return { width, height, label: `${width}x${height}` };
  });
  if (!sizes.length) throw new Error('At least one window size is required.');
  return sizes;
}

function parseThemes(value) {
  const themes = value.split(',').map((entry) => entry.trim()).filter(Boolean);
  if (!themes.length || themes.some((theme) => !['light', 'dark'].includes(theme))) {
    throw new Error('--themes must contain light and/or dark.');
  }
  return [...new Set(themes)];
}

function normalizeLabel(value) {
  return String(value ?? '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

// Kept self-contained so the exact same matcher can run in the page and in Node.
function labelMatchesScreen(screen, label, route = '') {
  const norm = (value) => String(value ?? '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  const candidates = [norm(label), norm(route)].filter(Boolean);
  const aliases = (screen.aliases ?? [screen.label, screen.id]).map(norm).filter(Boolean);
  if (screen.id === 'store-console') {
    return candidates.some((candidate) => candidate.includes('store console') || candidate === 'console' || candidate === 'store');
  }
  for (const candidate of candidates) {
    for (const alias of aliases) {
      if (candidate === alias) return true;
      if (alias.length >= 5 && candidate.includes(alias)) return true;
      if (candidate.length >= 5 && alias.includes(candidate)) return true;
    }
  }
  return false;
}

function loadContract(options) {
  if (!options.contract) {
    const rows = DEFAULT_SCREENS.map((screen) => ({ ...screen }));
    return applyScreenFilter(rows, options.screens);
  }
  const parsed = JSON.parse(readFileSync(options.contract, 'utf8'));
  const rows = Array.isArray(parsed) ? parsed : parsed.screens;
  if (!Array.isArray(rows) || rows.length === 0) throw new Error('Contract must contain a non-empty screens array.');
  const screens = rows.map((row, index) => {
    if (!row || typeof row !== 'object') throw new Error(`Invalid screen at index ${index}.`);
    const id = String(row.id ?? '').trim();
    const label = String(row.label ?? '').trim();
    if (!id || !label) throw new Error(`Screen ${index} needs id and label.`);
    return {
      id, label,
      aliases: Array.isArray(row.aliases) && row.aliases.length ? row.aliases.map(String) : [label, id],
      heading: String(row.heading ?? label),
      requiredStoreConsole: row.id === 'store-console',
    };
  });
  return applyScreenFilter(screens, options.screens);
}

function applyScreenFilter(screens, requested) {
  if (!requested) return screens;
  const wanted = requested.split(',').map((entry) => entry.trim().toLowerCase()).filter(Boolean);
  const filtered = screens.filter((screen) => wanted.includes(screen.id.toLowerCase()) || wanted.includes(screen.label.toLowerCase()));
  if (!filtered.length) throw new Error(`No contract screens matched: ${requested}`);
  return filtered;
}

function browserCandidates(options) {
  if (options.browserPath) {
    const resolved = path.resolve(options.browserPath);
    if (!existsSync(resolved)) throw new Error(`Browser path does not exist: ${resolved}`);
    if (resolved.endsWith('.app')) {
      const executable = path.join(resolved, 'Contents', 'MacOS', path.basename(resolved, '.app'));
      if (!existsSync(executable)) throw new Error(`Browser executable not found in ${resolved}`);
      return [{ id: path.basename(resolved), name: path.basename(resolved), executable }];
    }
    return [{ id: path.basename(resolved), name: path.basename(resolved), executable: resolved }];
  }
  const available = BROWSERS.filter((browser) => existsSync(browser.executable));
  if (!available.length) throw new Error('Neither Brave Browser.app nor Microsoft Edge.app is installed at the expected path.');
  if (options.browser === 'auto') return available;
  const selected = available.filter((browser) => browser.id === options.browser);
  if (!selected.length) throw new Error(`${options.browser} is not installed at the expected path.`);
  return selected;
}

function findFreePort() {
  return new Promise((resolve, reject) => {
    const server = createProbeServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => port ? resolve(port) : reject(new Error('Could not reserve a loopback port.')));
    });
  });
}

async function startVite(root, preferredPort, cacheDir) {
  const require = createRequire(path.join(root, 'package.json'));
  const viteEntry = require.resolve('vite');
  const { createServer } = await import(pathToFileURL(viteEntry).href);
  const port = preferredPort || await findFreePort();
  const resolvedCache = cacheDir ?? await mkdtemp(path.join(os.tmpdir(), 'mrk-ui-verify-vite-'));
  const server = await createServer({
    root,
    cacheDir: resolvedCache,
    configFile: path.join(root, 'vite.config.mjs'),
    logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true, hmr: false },
  });
  await server.listen();
  const url = server.resolvedUrls?.local?.[0];
  if (!url) throw new Error('Vite did not report a loopback URL.');
  return { server, url, cacheDir: resolvedCache };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function truncate(value, max = 600) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function parseColor(value) {
  const match = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,/\s]+([\d.%]+))?\s*\)$/i.exec(String(value ?? '').trim());
  if (!match) return null;
  const alphaText = match[4];
  const alpha = alphaText === undefined ? 1 : alphaText.endsWith('%') ? Number(alphaText.slice(0, -1)) / 100 : Number(alphaText);
  return { r: Number(match[1]), g: Number(match[2]), b: Number(match[3]), a: Number.isFinite(alpha) ? alpha : 1 };
}

function luminance(color) {
  const channel = (value) => {
    const normalized = value / 255;
    return normalized <= 0.04045 ? normalized / 12.92 : ((normalized + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
}

function contrastRatio(first, second) {
  const a = luminance(first);
  const b = luminance(second);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

function surfaceColor(state) {
  const colors = state?.colors ?? state;
  for (const value of [colors?.sidebarBg, colors?.bodyBg, colors?.cardBg]) {
    const color = parseColor(value);
    if (color && color.a > 0.15) return color;
  }
  return null;
}

function looksLikeTheme(state, theme) {
  const color = surfaceColor(state);
  if (!color) return false;
  const light = luminance(color);
  return theme === 'dark' ? light < 0.5 : light >= 0.5;
}

class CdpClient {
  constructor(webSocketUrl) {
    this.webSocketUrl = webSocketUrl;
    this.socket = null;
    this.nextId = 1;
    this.pending = new Map();
    this.handlers = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      const socket = new WebSocket(this.webSocketUrl);
      this.socket = socket;
      const timer = setTimeout(() => reject(new Error('Timed out connecting to the browser DevTools socket.')), 10_000);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('The browser DevTools socket failed.')); }, { once: true });
      socket.addEventListener('message', (event) => this.onMessage(event.data));
      socket.addEventListener('close', () => {
        for (const pending of this.pending.values()) {
          clearTimeout(pending.timer);
          pending.reject(new Error('The browser DevTools socket closed.'));
        }
        this.pending.clear();
      });
    });
  }

  onMessage(data) {
    let message;
    try { message = JSON.parse(typeof data === 'string' ? data : String(data)); } catch { return; }
    if (message.id) {
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      clearTimeout(pending.timer);
      if (message.error) pending.reject(new Error(`${message.error.message ?? 'CDP error'} (${message.error.code ?? 'unknown'})`));
      else pending.resolve(message.result ?? {});
      return;
    }
    if (!message.method) return;
    const handlers = this.handlers.get(message.method);
    if (!handlers) return;
    for (const handler of handlers) {
      try { handler(message.params ?? {}, message.sessionId); } catch { /* Verification must continue. */ }
    }
  }

  on(method, handler) {
    if (!this.handlers.has(method)) this.handlers.set(method, new Set());
    this.handlers.get(method).add(handler);
    return () => this.handlers.get(method)?.delete(handler);
  }

  send(method, params = {}, sessionId = undefined) {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`Cannot send ${method}: DevTools socket is not open.`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timed out waiting for ${method}.`));
      }, CDP_TIMEOUT_MS);
      this.pending.set(id, { resolve, reject, timer });
      this.socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  async close() {
    try { this.socket?.close(); } catch { /* Already closed. */ }
  }
}

async function launchBrowser(candidate, timeout) {
  const profile = await mkdtemp(path.join(os.tmpdir(), 'mrk-ui-verify-'));
  const args = [
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-domain-reliability',
    '--disable-client-side-phishing-detection',
    '--disable-sync',
    '--disable-extensions',
    '--disable-default-apps',
    '--disable-popup-blocking',
    '--metrics-recording-only',
    '--mute-audio',
    '--hide-scrollbars',
    '--no-pings',
    '--window-size=1440,900',
    'about:blank',
  ];
  const child = spawn(candidate.executable, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr?.on('data', (chunk) => { stderr = `${stderr}${chunk}`.slice(-8_000); });
  const activePortFile = path.join(profile, 'DevToolsActivePort');
  const deadline = Date.now() + timeout;
  let port = null;
  let browserPath = null;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) break;
    try {
      const content = await readFile(activePortFile, 'utf8');
      const [portLine, pathLine] = content.trim().split(/\r?\n/);
      if (portLine && pathLine) { port = Number(portLine); browserPath = pathLine; break; }
    } catch { /* Not written yet. */ }
    await delay(120);
  }
  if (!port || !browserPath) {
    child.kill('SIGKILL');
    await rm(profile, { recursive: true, force: true });
    throw new Error(`The browser did not expose a DevTools endpoint.${stderr ? ` ${truncate(stderr, 800)}` : ''}`);
  }
  const cdp = new CdpClient(`ws://127.0.0.1:${port}${browserPath}`);
  try {
    await cdp.connect();
  } catch (error) {
    child.kill('SIGKILL');
    await rm(profile, { recursive: true, force: true });
    throw error;
  }
  return { child, profile, cdp, candidate, stderr: () => stderr };
}

async function stopBrowser(browser) {
  if (!browser) return;
  try { await browser.cdp.send('Browser.close'); } catch { /* The socket may already be closed. */ }
  await delay(150);
  if (browser.child.exitCode === null) {
    browser.child.kill('SIGTERM');
    const deadline = Date.now() + 2_000;
    while (browser.child.exitCode === null && Date.now() < deadline) await delay(80);
    if (browser.child.exitCode === null) browser.child.kill('SIGKILL');
  }
  await browser.cdp.close();
  await rm(browser.profile, { recursive: true, force: true });
}

const PAGE_HELPERS = `
  const mrkVisible = (element) => {
    if (!element || !(element instanceof Element)) return false;
    const rect = element.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return false;
    const style = getComputedStyle(element);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) < 0.05) return false;
    if (typeof element.checkVisibility === 'function' && !element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    return true;
  };
  const mrkText = (element) => String(element?.innerText ?? element?.textContent ?? '').replace(/\\s+/g, ' ').trim();
  const mrkNavRoots = () => {
    const nav = [...document.querySelectorAll('nav, [role="navigation"]')];
    return nav.length ? nav : [...document.querySelectorAll('aside, [data-sidebar]')];
  };
  const mrkNavItems = () => {
    const roots = mrkNavRoots();
    const seen = new Set();
    const items = [];
    for (const root of roots) {
      for (const element of root.querySelectorAll('a[href], button, [role="link"], [role="button"], [data-route], [data-page]')) {
        if (seen.has(element) || !mrkVisible(element)) continue;
        seen.add(element);
        const label = mrkText(element) || element.getAttribute('aria-label') || element.getAttribute('title') || '';
        const route = element.getAttribute('data-route') || element.getAttribute('data-page') || element.getAttribute('href') || '';
        if (!label && !route) continue;
        const active = element.getAttribute('aria-current') === 'page' || element.getAttribute('data-state') === 'active'
          || element.getAttribute('aria-selected') === 'true' || element.classList.contains('active');
        items.push({ label, route, active });
      }
    }
    return items;
  };
  const mrkActiveLabel = () => {
    const roots = mrkNavRoots();
    for (const root of roots) {
      const element = root.querySelector('[aria-current="page"], [data-state="active"], [aria-selected="true"], .active, .nav-item.active');
      if (element && mrkVisible(element)) return mrkText(element);
    }
    return null;
  };
  const mrkHeading = () => {
    const rows = [...document.querySelectorAll('main h1, #main-content h1, h1')].filter(mrkVisible);
    return rows[0] ? mrkText(rows[0]) : null;
  };
  const mrkColor = (element, property) => element ? getComputedStyle(element)[property] : null;
`;

async function createPageSession(cdp, bridgeSource) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const send = (method, params = {}) => cdp.send(method, params, sessionId);
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Network.enable');
  if (bridgeSource) await send('Page.addScriptToEvaluateOnNewDocument', { source: bridgeSource });
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', {
      expression, returnByValue: true, awaitPromise: true, userGesture: true,
    });
    if (exceptionDetails) {
      const description = exceptionDetails.exception?.description ?? exceptionDetails.text ?? 'Page evaluation failed.';
      throw new Error(truncate(description, 800));
    }
    return result?.value;
  };
  return { targetId, sessionId, send, evaluate };
}

function createCollector(label) {
  return { label, consoleErrors: [], pageErrors: [], logErrors: [], networkFailures: [] };
}

function formatConsoleArgs(args) {
  return (args ?? []).map((argument) => {
    if (argument.value !== undefined) return truncate(argument.value, 500);
    if (argument.description) return truncate(argument.description, 500);
    return argument.type ?? 'value';
  }).join(' ');
}

async function waitForPage(page, timeout) {
  const deadline = Date.now() + timeout;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const ready = await page.evaluate(`(() => {
        const root = document.querySelector('#root');
        const nav = document.querySelector('nav, aside, [data-sidebar]');
        const text = document.body ? document.body.innerText : '';
        return document.readyState === 'complete' && !!root && root.children.length > 0 && !!nav
          && !text.includes('Connecting to the app and loading project settings');
      })()`);
      if (ready) return;
    } catch (error) { lastError = error; }
    await delay(150);
  }
  throw new Error(`The application did not become ready.${lastError ? ` ${lastError.message}` : ''}`);
}

async function pageState(page) {
  return page.evaluate(`(() => {
    ${PAGE_HELPERS}
    const headingElement = [...document.querySelectorAll('main h1, #main-content h1, h1')].filter(mrkVisible)[0] ?? null;
    const heading = headingElement ? mrkText(headingElement) : null;
    const nav = mrkNavItems();
    const aside = document.querySelector('aside, [data-sidebar], .sidebar, .app-sidebar');
    const main = document.querySelector('main, #main-content');
    const bodyStyle = getComputedStyle(document.body);
    const card = [...document.querySelectorAll('main .card, main [class*="card"]')].filter(mrkVisible)[0] ?? null;
    const primary = [...document.querySelectorAll('main button, main .button')].filter(mrkVisible)[0] ?? null;
    const variables = {};
    for (const name of ['--background', '--foreground', '--card', '--primary', '--border', '--muted']) {
      variables[name] = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }
    const clippedByAncestor = (element) => {
      let parent = element.parentElement;
      while (parent && parent !== document.body) {
        const style = getComputedStyle(parent);
        if (['auto', 'scroll', 'hidden', 'clip'].includes(style.overflowX)) return true;
        parent = parent.parentElement;
      }
      return false;
    };
    const offenders = [...document.querySelectorAll('main *, aside *')].filter((element) => {
      if (!mrkVisible(element)) return false;
      const rect = element.getBoundingClientRect();
      if (rect.right <= innerWidth + 2) return false;
      return !clippedByAncestor(element);
    }).slice(0, 8).map((element) => ({
      tag: element.tagName.toLowerCase(),
      className: typeof element.className === 'string' ? element.className.slice(0, 120) : '',
      right: Math.round(element.getBoundingClientRect().right),
      width: Math.round(element.getBoundingClientRect().width),
    }));
    const documentElement = document.documentElement;
    const shell = document.querySelector('.app-shell, .shell-frame, #root > div');
    const navCollapsed = document.querySelector('nav[data-collapsed]')?.getAttribute('data-collapsed') ?? null;
    return {
      title: document.title,
      heading,
      activeLabel: mrkActiveLabel(),
      nav,
      shell: shell ? {
        className: typeof shell.className === 'string' ? shell.className.slice(0, 200) : '',
        gridTemplateColumns: getComputedStyle(shell).gridTemplateColumns,
      } : null,
      navCollapsed,
      mainWidth: main ? Math.round(main.getBoundingClientRect().width) : null,
      aside: aside ? {
        tag: aside.tagName.toLowerCase(),
        className: typeof aside.className === 'string' ? aside.className.slice(0, 120) : '',
        width: Math.round(aside.getBoundingClientRect().width),
      } : null,
      overflow: {
        document: documentElement.scrollWidth > documentElement.clientWidth + 2,
        body: document.body.scrollWidth > document.body.clientWidth + 2,
        main: main ? main.scrollWidth > main.clientWidth + 2 : false,
        viewportWidth: innerWidth,
        offenders,
      },
      colors: {
        bodyBg: bodyStyle.backgroundColor,
        bodyColor: bodyStyle.color,
        sidebarBg: mrkColor(aside, 'backgroundColor'),
        cardBg: mrkColor(card, 'backgroundColor'),
        headingColor: mrkColor(headingElement, 'color'),
        primaryBg: mrkColor(primary, 'backgroundColor'),
        colorScheme: bodyStyle.colorScheme,
        htmlClass: document.documentElement.className,
        dataTheme: document.documentElement.dataset.theme || document.body.dataset.theme || null,
        variables,
      },
    };
  })()`);
}

async function activateScreen(page, screen) {
  const result = await page.evaluate(`(() => {
    ${PAGE_HELPERS}
    const screen = ${JSON.stringify(screen)};
    const matcher = (${labelMatchesScreen.toString()});
    const items = mrkNavItems();
    const index = items.findIndex((item) => matcher(screen, item.label, item.route));
    if (index < 0) return { ok: false, items: items.map(({ label, route, active }) => ({ label, route, active })) };
    const roots = mrkNavRoots();
    const seen = new Set();
    const elements = [];
    for (const root of roots) {
      for (const element of root.querySelectorAll('a[href], button, [role="link"], [role="button"], [data-route], [data-page]')) {
        if (seen.has(element) || !mrkVisible(element)) continue;
        seen.add(element);
        const label = mrkText(element) || element.getAttribute('aria-label') || element.getAttribute('title') || '';
        const route = element.getAttribute('data-route') || element.getAttribute('data-page') || element.getAttribute('href') || '';
        if (!label && !route) continue;
        elements.push(element);
      }
    }
    const target = elements[index];
    if (!target) return { ok: false, items: items.map(({ label, route, active }) => ({ label, route, active })) };
    target.click();
    return { ok: true, label: items[index].label, route: items[index].route };
  })()`);
  if (result?.ok) await delay(260);
  return result ?? { ok: false, items: [] };
}

async function findThemeControls(page) {
  return page.evaluate(`(() => {
    ${PAGE_HELPERS}
    const rows = [...document.querySelectorAll('button, [role="switch"], [role="button"], a, label')].filter(mrkVisible);
    const controls = [];
    for (const element of rows) {
      if (element.closest('nav')) continue;
      const label = [mrkText(element), element.getAttribute('aria-label'), element.getAttribute('title')].filter(Boolean).join(' ');
      const normalized = label.toLowerCase();
      if (!/(theme|appearance|dark mode|light mode|color scheme|colour scheme)/.test(normalized)) continue;
      if (/(store|listing|account)/.test(normalized)) continue;
      controls.push({
        label: element.getAttribute('aria-label') || element.getAttribute('title') || label,
        tag: element.tagName.toLowerCase(),
        ariaPressed: element.getAttribute('aria-pressed'),
        ariaExpanded: element.getAttribute('aria-expanded'),
      });
    }
    return controls;
  })()`);
}

async function clickThemeChoice(page, theme) {
  return page.evaluate(`(() => {
    ${PAGE_HELPERS}
    const theme = ${JSON.stringify(theme)};
    const rows = [...document.querySelectorAll('button, [role="switch"], [role="button"], a, label')].filter(mrkVisible);
    const candidates = rows.filter((element) => {
      if (element.closest('nav')) return false;
      const label = [mrkText(element), element.getAttribute('aria-label'), element.getAttribute('title')].filter(Boolean).join(' ').toLowerCase();
      if (!/(theme|appearance|dark mode|light mode|color scheme|colour scheme)/.test(label)) return false;
      return !/(store|listing|account)/.test(label);
    });
    const preferred = candidates.find((element) => {
      const label = [mrkText(element), element.getAttribute('aria-label'), element.getAttribute('title')].filter(Boolean).join(' ').toLowerCase();
      return label.includes(theme) && !label.includes('system');
    }) ?? candidates[0];
    if (!preferred) return null;
    const label = preferred.getAttribute('aria-label') || preferred.getAttribute('title') || mrkText(preferred);
    preferred.click();
    return label;
  })()`);
}

async function setTheme(page, theme, themeControls) {
  const controls = Array.isArray(themeControls) ? themeControls : themeControls ? [themeControls] : [];
  // A working explicit switch must override the OS preference.
  const systemTheme = controls.length ? (theme === 'light' ? 'dark' : 'light') : theme;
  await page.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: systemTheme }] });
  await delay(90);
  let state = await pageState(page);
  if (controls.length) {
    const explicit = String(state.colors.dataTheme ?? '').toLowerCase();
    if (explicit !== theme || !looksLikeTheme(state, theme)) {
      const clicked = await clickThemeChoice(page, theme);
      if (clicked) {
        await delay(220);
        state = await pageState(page);
      }
    }
    if (!looksLikeTheme(state, theme)) {
      const clicked = await clickThemeChoice(page, theme);
      if (clicked) {
        await delay(220);
        state = await pageState(page);
      }
    }
  }
  return state;
}

async function capturePng(page, directory, name, width, height, maxWidth, maxHeight) {
  const scale = Math.min(1, maxWidth / width, maxHeight ? maxHeight / height : 1);
  const { data } = await page.send('Page.captureScreenshot', {
    format: 'png',
    fromSurface: true,
    captureBeyondViewport: false,
    clip: { x: 0, y: 0, width, height, scale },
  });
  await mkdir(directory, { recursive: true });
  const file = path.join(directory, `${name}.png`);
  await writeFile(file, Buffer.from(data, 'base64'));
  return file;
}

function gitMetadata(root) {
  try {
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
    const status = execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim();
    return { head, dirty: status.length > 0 };
  } catch {
    return { head: null, dirty: null };
  }
}

async function findCollapseControl(page) {
  return page.evaluate(`(() => {
    ${PAGE_HELPERS}
    for (const element of document.querySelectorAll('button, [role="button"], [role="switch"]')) {
      if (!mrkVisible(element) || element.closest('nav')) continue;
      const label = mrkText(element) || element.getAttribute('aria-label') || element.getAttribute('title') || '';
      if (!/(collapse|expand|sidebar|side bar|panel|menu)/i.test(label)) continue;
      if (/(switch project|another project|navigation|store|account)/i.test(label)) continue;
      return { label, ariaExpanded: element.getAttribute('aria-expanded'), ariaPressed: element.getAttribute('aria-pressed'), tag: element.tagName.toLowerCase() };
    }
    return null;
  })()`);
}

async function toggleCollapse(page) {
  return page.evaluate(`(() => {
    ${PAGE_HELPERS}
    for (const element of document.querySelectorAll('button, [role="button"], [role="switch"]')) {
      if (!mrkVisible(element) || element.closest('nav')) continue;
      const label = mrkText(element) || element.getAttribute('aria-label') || element.getAttribute('title') || '';
      if (!/(collapse|expand|sidebar|side bar|panel|menu)/i.test(label)) continue;
      if (/(switch project|another project|navigation|store|account)/i.test(label)) continue;
      element.click();
      return label;
    }
    return null;
  })()`);
}

async function checkTabbing(page) {
  await page.evaluate(`(() => { document.activeElement?.blur?.(); window.focus(); return true; })()`);
  const stops = [];
  for (let index = 0; index < 12; index += 1) {
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
    await delay(45);
    const stop = await page.evaluate(`(() => {
      ${PAGE_HELPERS}
      const element = document.activeElement;
      if (!element || element === document.body || element === document.documentElement) return null;
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return {
        tag: element.tagName.toLowerCase(),
        label: (mrkText(element) || element.getAttribute('aria-label') || element.getAttribute('title') || element.getAttribute('name') || element.getAttribute('id') || '').slice(0, 120),
        visible: mrkVisible(element) && rect.bottom > 0 && rect.top < innerHeight && rect.right > 0 && rect.left < innerWidth,
        focusVisible: element.matches(':focus-visible'),
        outline: style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0,
        boxShadow: style.boxShadow !== 'none',
        rect: { left: Math.round(rect.left), top: Math.round(rect.top), width: Math.round(rect.width), height: Math.round(rect.height) },
      };
    })()`);
    if (stop) stops.push(stop);
  }
  await page.evaluate(`(() => { document.activeElement?.blur?.(); return true; })()`);
  const unique = [...new Set(stops.map((stop) => `${stop.tag}|${stop.label}|${stop.rect.left}|${stop.rect.top}`))];
  return {
    stops,
    unique: unique.length,
    visible: stops.every((stop) => stop.visible),
    indicator: stops.some((stop) => stop.focusVisible && (stop.outline || stop.boxShadow)),
  };
}

async function seedSyntheticProject(page) {
  const clicked = await page.evaluate(`(() => {
    ${PAGE_HELPERS}
    const rows = [...document.querySelectorAll('button, [role="button"], a.button')].filter(mrkVisible);
    const matchLabel = (element) => [mrkText(element), element.getAttribute('aria-label')].filter(Boolean).join(' ');
    const describe = (element) => {
      const describedBy = element.getAttribute('aria-describedby');
      return {
        label: mrkText(element) || element.getAttribute('aria-label') || '',
        disabled: element.disabled === true || element.getAttribute('aria-disabled') === 'true',
        describedBy: describedBy ? document.getElementById(describedBy)?.textContent?.trim() ?? null : null,
      };
    };
    const candidates = rows.filter((element) => /(choose|open|select|load).*(another )?project|project folder|choose your app/i.test(matchLabel(element))
      && !/help/i.test(matchLabel(element)));
    const reasons = ['guided-project-choose-reason', 'draft-choose-reason']
      .map((id) => document.getElementById(id)?.textContent?.trim() ?? null).filter(Boolean);
    const target = candidates.find((element) => element.disabled !== true && element.getAttribute('aria-disabled') !== 'true');
    if (!target) return { label: null, candidates: candidates.map(describe), reasons, labels: rows.map((element) => mrkText(element) || element.getAttribute('aria-label') || '').filter(Boolean) };
    const label = mrkText(target) || target.getAttribute('aria-label') || '';
    target.click();
    return { label, candidates: candidates.map(describe), reasons };
  })()`);
  if (!clicked?.label) {
    return {
      ok: false,
      detail: clicked?.reasons?.length ? `Project selection is blocked: ${clicked.reasons.join(' ')}` : 'No enabled project-selection control was found.',
      buttons: clicked?.labels ?? [],
      candidates: clicked?.candidates ?? [],
      reasons: clicked?.reasons ?? [],
    };
  }
  const label = clicked.label;
  const deadline = Date.now() + 6_000;
  while (Date.now() < deadline) {
    const text = await page.evaluate('document.body ? document.body.innerText : ""');
    if (String(text).includes('Northstar Notes')) return { ok: true, clicked: label, project: SYNTHETIC_PROJECT.name, candidates: clicked.candidates, reasons: clicked.reasons };
    await delay(120);
  }
  return { ok: false, clicked: label, detail: `The synthetic project did not appear after clicking "${label}".`, candidates: clicked.candidates, reasons: clicked.reasons };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) { console.log(usage()); return 0; }
  const sizes = parseSizes(options.sizes);
  const themes = parseThemes(options.themes);
  const screens = loadContract(options);
  const desktopRoot = path.resolve(options.root);
  if (!existsSync(path.join(desktopRoot, 'package.json'))) throw new Error(`Not a desktop app root: ${desktopRoot}`);
  const git = gitMetadata(desktopRoot);
  const startedAt = new Date().toISOString();
  let vite = null;
  let browser = null;
  let page = null;
  let currentCollector = createCollector('boot');
  const bridge = { calls: [], unexpected: [], writes: [] };
  const report = {
    schemaVersion: 1,
    tool: 'desktop/tools/verify_redesigned_ui.mjs',
    startedAt,
    checkout: { root: desktopRoot, ...git },
    options: { sizes: sizes.map((size) => size.label), themes, screens: screens.map((screen) => screen.id), bridge: options.bridge, seedProject: options.seedProject },
    browser: null,
    server: null,
    screens: [],
    themeColors: [],
    controls: {},
    results: [],
    failures: [],
    bridge,
  };
  try {
    if (options.bridge === 'preview') process.env.VITE_MRK_BROWSER_PREVIEW = '1';
    else delete process.env.VITE_MRK_BROWSER_PREVIEW;
    const baseUrl = options.url ?? null;
    if (baseUrl) {
      const target = new URL(baseUrl);
      if (target.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(target.hostname)
          || !target.port || target.username || target.password) {
        throw new Error('--url must be an explicit loopback HTTP URL.');
      }
      report.server = { url: baseUrl, mode: 'external' };
    } else {
      vite = await startVite(desktopRoot, options.port, options.cacheDir);
      report.server = { url: vite.url.replace(/\/$/, '/'), mode: 'vite', cacheDir: options.cacheDir ? vite.cacheDir : 'temporary', fixture: options.bridge };
    }
    const candidates = browserCandidates(options);
    let launchError = null;
    for (const candidate of candidates) {
      try {
        browser = await launchBrowser(candidate, 20_000);
        launchError = null;
        break;
      } catch (error) { launchError = error; }
    }
    if (!browser) throw launchError ?? new Error('Could not launch an installed browser.');
    report.browser = { name: browser.candidate.name, executable: browser.candidate.executable };

    const fixture = options.bridge === 'native'
      ? {
        ...createSyntheticReadFixtures({ desktopRoot, seedProject: options.seedProject }),
        ...(options.fixture ? JSON.parse(readFileSync(options.fixture, 'utf8')) : {}),
      }
      : null;
    // Preview supplies the project; the two Store providers use direct read IPC.
    const bridgeSource = createSyntheticBridgeSource(fixture ?? {}, { allowChooseProject: options.seedProject });
    page = await createPageSession(browser.cdp, bridgeSource);

    browser.cdp.on('Runtime.consoleAPICalled', (params, sessionId) => {
      if (sessionId !== page.sessionId || params.type !== 'error') return;
      currentCollector.consoleErrors.push(truncate(formatConsoleArgs(params.args), 500));
    });
    browser.cdp.on('Runtime.exceptionThrown', (params, sessionId) => {
      if (sessionId !== page.sessionId) return;
      const details = params.exceptionDetails ?? {};
      currentCollector.pageErrors.push(truncate(details.exception?.description ?? details.text ?? 'Unhandled page exception', 500));
    });
    browser.cdp.on('Log.entryAdded', (params, sessionId) => {
      if (sessionId !== page.sessionId || params.entry?.level !== 'error') return;
      const url = params.entry.url ?? '';
      // A browser may request /favicon.ico even though this local shell does
      // not ship one. That is not an application console/page error.
      if (/\/favicon\.(?:ico|png|svg)(?:[?#]|$)/i.test(url)) return;
      currentCollector.logErrors.push(truncate(params.entry.text, 500));
    });
    browser.cdp.on('Network.loadingFailed', (params, sessionId) => {
      if (sessionId !== page.sessionId || params.canceled) return;
      currentCollector.networkFailures.push(truncate(params.errorText ?? params.blockedReason ?? 'network failure', 300));
    });

    await page.send('Page.navigate', { url: report.server.url });
    await waitForPage(page, options.timeout);
    await delay(500);
    let bootState = await pageState(page);
    const bootErrors = [...currentCollector.consoleErrors, ...currentCollector.pageErrors, ...currentCollector.logErrors];
    if (bootErrors.length) {
      report.failures.push({ id: 'boot-errors', detail: bootErrors.slice(0, 8) });
    }
    if (!bootState.nav.length) report.failures.push({ id: 'navigation-missing', detail: 'No visible navigation controls were found after boot.' });
    if (options.seedProject) {
      report.controls.syntheticProject = await seedSyntheticProject(page);
      if (!report.controls.syntheticProject.ok) {
        report.failures.push({ id: 'synthetic-project', detail: report.controls.syntheticProject.detail ?? 'The synthetic project was not loaded.' });
      }
      await delay(350);
      bootState = await pageState(page);
    }

    const themeControls = await findThemeControls(page);
    if (themes.length > 1 && !themeControls.length) {
      report.failures.push({ id: 'theme-switch-missing', detail: 'No visible control could switch between light and dark.' });
    }
    const themeControl = themeControls[0] ?? null;
    report.controls.theme = themeControl;
    report.controls.themeControls = themeControls;
    const collapseControl = await findCollapseControl(page);
    report.controls.sidebarCollapse = collapseControl;

    const navLabelsAtBoot = bootState.nav.map((item) => item.label).filter(Boolean);
    for (const screen of screens) {
      const found = bootState.nav.some((item) => labelMatchesScreen(screen, item.label, item.route));
      report.screens.push({ id: screen.id, label: screen.label, found, heading: null, headingMatches: null, activeLabel: null, status: found ? 'pending' : 'missing' });
      if (!found) {
        report.failures.push({
          id: `missing-screen:${screen.id}`,
          detail: `No navigation control matched "${screen.label}". Visible navigation: ${navLabelsAtBoot.join(' | ') || '(none)'}`,
        });
      }
    }

    const screenById = new Map(report.screens.map((screen) => [screen.id, screen]));
    const missingScreens = new Set(report.screens.filter((screen) => !screen.found).map((screen) => screen.id));
    const screenContract = new Map(screens.map((screen) => [screen.id, screen]));

    for (const size of sizes) {
      await page.send('Emulation.setDeviceMetricsOverride', {
        width: size.width, height: size.height, deviceScaleFactor: 1, mobile: false,
        screenWidth: size.width, screenHeight: size.height,
      });
      for (const theme of themes) {
        for (const screen of screens) {
          const combo = { screen: screen.id, screenLabel: screen.label, size: size.label, theme };
          const comboFailures = [];
          if (missingScreens.has(screen.id)) {
            report.results.push({ ...combo, status: 'missing', checks: [{ id: 'route', ok: false, detail: 'Route was not present in navigation.' }] });
            continue;
          }
          currentCollector = createCollector(`${screen.id}:${theme}:${size.label}`);
          const themeState = await setTheme(page, theme, themeControls);
          const before = await pageState(page);
          const activation = await activateScreen(page, screen);
          await delay(220);
          const state = await pageState(page);
          const headingRegex = new RegExp(screenContract.get(screen.id)?.heading ?? screen.label, 'i');
          const headingVisible = !!state.heading;
          const headingMatches = headingVisible && headingRegex.test(state.heading);
          const titleMatches = headingRegex.test(state.title) || normalizeLabel(state.title).includes(normalizeLabel(screen.label));
          const overviewProjectHeading = screen.id === 'overview' && headingVisible
            && normalizeLabel(state.title).includes('overview');
          if (!activation.ok) comboFailures.push({ id: 'route', ok: false, detail: 'Navigation control disappeared before activation.' });
          if (!headingVisible) comboFailures.push({ id: 'heading-visible', ok: false, detail: 'No visible h1 was found.' });
          else if (!headingMatches && !(overviewProjectHeading && titleMatches)) {
            comboFailures.push({ id: 'heading-match', ok: false, detail: `Heading "${truncate(state.heading, 180)}" did not match /${headingRegex.source}/i.` });
          }
          if (state.overflow.document || state.overflow.body || state.overflow.main) {
            comboFailures.push({
              id: 'horizontal-overflow', ok: false,
              detail: `document=${state.overflow.document} body=${state.overflow.body} main=${state.overflow.main}${state.overflow.offenders.length ? `; offenders: ${state.overflow.offenders.map((row) => `${row.tag}.${row.className || '(no class)'}@${row.right}px`).join(', ')}` : ''}`,
            });
          }
          const errors = [...currentCollector.consoleErrors, ...currentCollector.pageErrors, ...currentCollector.logErrors];
          if (errors.length) comboFailures.push({ id: 'console-errors', ok: false, detail: errors.slice(0, 6) });
          if (state.colors.colorScheme && !state.colors.colorScheme.includes(theme) && !(theme === 'light' && state.colors.colorScheme === 'normal')) {
            comboFailures.push({ id: 'color-scheme', ok: false, detail: `Computed color-scheme "${state.colors.colorScheme}" did not include ${theme}.` });
          }
          const screenshot = options.pngDir && (options.pngMode === 'all' || comboFailures.length)
            ? await capturePng(page, options.pngDir, `${screen.id}-${theme}-${size.label}`, size.width, size.height, options.pngMaxWidth, options.pngMaxHeight)
            : null;
          const record = screenById.get(screen.id);
          if (record) {
            if (record.heading === null) {
              record.heading = state.heading;
              record.headingMatches = headingMatches || overviewProjectHeading;
              record.activeLabel = state.activeLabel;
              record.status = headingMatches || overviewProjectHeading ? 'present' : 'heading-mismatch';
            }
          }
          if (screen.id === 'overview') {
            report.themeColors.push({ size: size.label, theme, colors: state.colors, looksLikeTheme: looksLikeTheme(themeState, theme), screenshot });
          }
          report.results.push({ ...combo, status: comboFailures.length ? 'failed' : 'passed', heading: state.heading, title: state.title, activeLabel: state.activeLabel, theme: { requested: theme, looksLike: looksLikeTheme(state, theme), control: themeControls.map((control) => control.label).join(' | ') || null }, checks: comboFailures, screenshot });
        }
      }
    }

    // Both requested themes must be observably different through the explicit
    // control or OS media preference, not merely named in the contract.
    for (const size of sizes) {
      const rows = report.themeColors.filter((row) => row.size === size.label);
      if (themes.includes('light') && themes.includes('dark')) {
        const light = rows.find((row) => row.theme === 'light');
        const dark = rows.find((row) => row.theme === 'dark');
        if (!light || !dark) {
          report.failures.push({ id: `themes-missing:${size.label}`, detail: 'A light or dark overview observation was not captured.' });
          continue;
        }
        const lightSurface = surfaceColor(light.colors);
        const darkSurface = surfaceColor(dark.colors);
        const difference = lightSurface && darkSurface ? Math.abs(luminance(lightSurface) - luminance(darkSurface)) : 0;
        if (!lightSurface || !darkSurface || difference < 0.2) {
          report.failures.push({
            id: `themes-not-distinct:${size.label}`,
            detail: `Computed surfaces did not change enough: light=${light.colors.bodyBg}/${light.colors.sidebarBg}, dark=${dark.colors.bodyBg}/${dark.colors.sidebarBg}.`,
          });
        }
        for (const row of [light, dark]) {
          const background = surfaceColor(row.colors);
          const foreground = parseColor(row.colors.bodyColor);
          if (!background || !foreground) {
            report.failures.push({ id: `theme-colors-unreadable:${size.label}:${row.theme}`, detail: `Could not parse background/foreground: ${row.colors.bodyBg} / ${row.colors.bodyColor}.` });
          } else {
            const ratio = contrastRatio(background, foreground);
            if (ratio < 3) {
              report.failures.push({ id: `theme-contrast:${size.label}:${row.theme}`, detail: `Body text contrast is ${ratio.toFixed(2)}:1 (minimum 3:1).` });
            }
          }
        }
      }
    }
    if (themes.includes('dark') && !themeControls.length && report.themeColors.filter((row) => row.theme === 'dark').every((row) => !row.looksLikeTheme)) {
      report.failures.push({ id: 'dark-theme-unavailable', detail: 'No explicit theme control was found and prefers-color-scheme: dark did not produce a dark computed surface.' });
    }

    // Sidebar collapse is a product control, not a narrow-window CSS accident.
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false, screenWidth: 1440, screenHeight: 900 });
    await setTheme(page, 'light', themeControls);
    const overview = screens.find((screen) => screen.id === 'overview') ?? screens[0];
    if (overview && !missingScreens.has(overview.id)) await activateScreen(page, overview);
    const collapseBefore = await pageState(page);
    if (!collapseControl) {
      report.controls.sidebarCollapseResult = { ok: false, detail: 'No visible collapse/expand control was found in the sidebar.' };
      report.failures.push({ id: 'sidebar-collapse-missing', detail: 'No visible collapse/expand control was found in the sidebar.' });
    } else {
      const clicked = await toggleCollapse(page);
      await delay(350);
      const collapseAfter = await pageState(page);
      const widthChange = collapseBefore.aside && collapseAfter.aside ? Math.abs(collapseBefore.aside.width - collapseAfter.aside.width) : 0;
      const mainWidthChange = collapseBefore.mainWidth !== null && collapseAfter.mainWidth !== null
        ? Math.abs(collapseBefore.mainWidth - collapseAfter.mainWidth) : 0;
      const layoutChanged = collapseBefore.aside?.className !== collapseAfter.aside?.className
        || collapseBefore.nav.length !== collapseAfter.nav.length
        || collapseBefore.shell?.className !== collapseAfter.shell?.className
        || collapseBefore.shell?.gridTemplateColumns !== collapseAfter.shell?.gridTemplateColumns
        || collapseBefore.navCollapsed !== collapseAfter.navCollapsed;
      const ok = !!clicked && (widthChange >= 16 || mainWidthChange >= 16 || layoutChanged);
      report.controls.sidebarCollapseResult = {
        ok, clicked, widthBefore: collapseBefore.aside?.width ?? null, widthAfter: collapseAfter.aside?.width ?? null,
        mainWidthBefore: collapseBefore.mainWidth, mainWidthAfter: collapseAfter.mainWidth,
        layoutChanged, detail: ok ? null : 'The collapse control did not change the sidebar width, main width, or an observable collapsed state.',
      };
      if (!ok) report.failures.push({ id: 'sidebar-collapse', detail: report.controls.sidebarCollapseResult.detail });
      if (ok && collapseAfter.aside && collapseBefore.aside && collapseAfter.aside.width < collapseBefore.aside.width) {
        await toggleCollapse(page);
        await delay(250);
        const restored = await pageState(page);
        report.controls.sidebarCollapseResult.restored = restored.aside?.width === collapseBefore.aside?.width;
      }
      if (collapseAfter.overflow.document || collapseAfter.overflow.body) {
        report.failures.push({ id: 'sidebar-collapse-overflow', detail: 'Horizontal overflow appeared after collapsing the sidebar.' });
      }
    }

    // Tab order and focus visibility.
    const tabbing = await checkTabbing(page);
    report.controls.tabbing = tabbing;
    if (tabbing.unique < 3) report.failures.push({ id: 'tab-order', detail: `Only ${tabbing.unique} unique Tab stop(s) were observed.` });
    if (!tabbing.visible) report.failures.push({ id: 'tab-offscreen', detail: 'A Tab stop was not visible in the viewport.' });
    if (!tabbing.indicator) report.failures.push({ id: 'tab-focus-indicator', detail: 'No focused Tab stop exposed a visible outline or focus ring.' });

    // Synthetic bridge safety. Writes are refused by the injected bridge; the
    // verifier's own navigation must never attempt one.
    const liveBridge = await page.evaluate(`(() => {
      const value = window.__MRK_VERIFIER_BRIDGE__;
      return value ? { calls: value.calls, unexpected: value.unexpected, writes: value.writes } : null;
    })()`);
    if (liveBridge) {
      report.bridge.calls = liveBridge.calls;
      report.bridge.unexpected = liveBridge.unexpected;
      report.bridge.writes = liveBridge.writes;
    }
    if (report.bridge.writes.length) {
      report.failures.push({ id: 'bridge-write-attempt', detail: `Navigation attempted write command(s): ${[...new Set(report.bridge.writes)].join(', ')}` });
    }
    report.bridge.unexpectedCommands = [...new Set(report.bridge.unexpected)];

    for (const screen of report.screens) {
      if (screen.status === 'pending') screen.status = screen.found ? 'present' : 'missing';
    }
    const failedScreens = report.results.filter((row) => row.status === 'failed');
    const missing = report.screens.filter((screen) => !screen.found);
    if (failedScreens.length) {
      const grouped = new Map();
      for (const row of failedScreens) {
        for (const check of row.checks) {
          const key = `${check.id}:${check.detail}`;
          if (!grouped.has(key)) grouped.set(key, []);
          grouped.get(key).push(`${row.screen}@${row.size}/${row.theme}`);
        }
      }
      for (const [key, combos] of grouped) {
        const separator = key.indexOf(':');
        const id = key.slice(0, separator);
        const detail = key.slice(separator + 1);
        report.failures.push({ id, detail: `${detail} (${combos.length} combination(s): ${combos.slice(0, 6).join(', ')}${combos.length > 6 ? ', …' : ''})` });
      }
    }
    report.completedAt = new Date().toISOString();
    report.summary = {
      screens: screens.length,
      foundScreens: report.screens.filter((screen) => screen.found).length,
      missingScreens: missing.map((screen) => screen.label),
      combinations: report.results.length,
      passedCombinations: report.results.filter((row) => row.status === 'passed').length,
      failedCombinations: failedScreens.length,
      themeControl: !!themeControls.length,
      sidebarCollapse: !!collapseControl,
      pngFiles: new Set([...report.results, ...report.themeColors].map((row) => row.screenshot).filter(Boolean)).size,
      failures: report.failures.length,
      result: report.failures.length ? 'FAIL' : 'PASS',
    };
  } catch (error) {
    report.completedAt = new Date().toISOString();
    report.summary = { result: 'ERROR', failures: report.failures.length + 1 };
    report.failures.push({ id: 'verifier-error', detail: truncate(error?.stack ?? error?.message ?? error, 2_000) });
    report.error = truncate(error?.message ?? error, 2_000);
  } finally {
    try { await stopBrowser(browser); } catch { /* Best effort. */ }
    try { await vite?.server?.close(); } catch { /* Best effort. */ }
    if (vite?.cacheDir && !options.cacheDir) {
      try { await rm(vite.cacheDir, { recursive: true, force: true }); } catch { /* Best effort. */ }
    }
  }

  const passed = report.summary?.result === 'PASS';
  if (options.report) {
    await mkdir(path.dirname(options.report), { recursive: true });
    await writeFile(options.report, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }
  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printSummary(report);
  }
  if (report.summary?.result === 'ERROR') return 2;
  return passed ? 0 : 1;
}

function printSummary(report) {
  const lines = [];
  lines.push('Mobile Release Kit redesigned UI verification');
  lines.push(`checkout: ${report.checkout.root} @ ${report.checkout.head ?? 'unknown'}${report.checkout.dirty ? ' (dirty)' : ''}`);
  lines.push(`server: ${report.server?.url ?? 'not started'} (${report.server?.mode ?? 'unknown'}, loopback)`);
  lines.push(`browser: ${report.browser?.name ?? 'not launched'} (${report.browser?.executable ?? 'n/a'})`);
  lines.push(`matrix: ${report.options.sizes.join(', ')} · themes ${report.options.themes.join(', ')} · fixture ${report.options.bridge}`);
  lines.push('');
  lines.push('Screens:');
  for (const screen of report.screens) {
    const mark = screen.found ? (screen.status === 'present' ? 'PASS' : '!') : 'MISSING';
    lines.push(`  ${mark.padEnd(7)} ${screen.label}${screen.heading ? ` — "${truncate(screen.heading, 110)}"` : ''}`);
  }
  lines.push('');
  lines.push(`Synthetic bridge: ${report.bridge.calls?.length ?? 0} read call(s), ${report.bridge.writes?.length ?? 0} write attempt(s), ${report.bridge.unexpected?.length ?? 0} unexpected command(s)`);
  if (report.bridge.unexpectedCommands?.length) lines.push(`  unexpected: ${report.bridge.unexpectedCommands.slice(0, 12).join(', ')}`);
  lines.push(`Theme control: ${report.controls.themeControls?.length ? `present (${report.controls.themeControls.map((control) => control.label).join(' | ')})` : 'not found (OS prefers-color-scheme only)'}`);
  lines.push(`Sidebar collapse: ${report.controls.sidebarCollapse ? `present ("${report.controls.sidebarCollapse.label}")` : 'not found'}`);
  if (report.controls.sidebarCollapseResult) {
    const row = report.controls.sidebarCollapseResult;
    lines.push(`  result: ${row.ok ? 'PASS' : 'FAIL'}${row.widthBefore !== undefined ? ` · width ${row.widthBefore}px → ${row.widthAfter}px` : ''}`);
  }
  if (report.controls.tabbing) {
    const row = report.controls.tabbing;
    lines.push(`Tab order: ${row.unique} unique stop(s), visible=${row.visible}, focus indicator=${row.indicator}`);
  }
  for (const row of report.themeColors) {
    lines.push(`Computed ${row.theme} ${row.size}: body ${row.colors.bodyBg}, sidebar ${row.colors.sidebarBg}, text ${row.colors.bodyColor}, scheme ${row.colors.colorScheme}, requested-theme-observed=${row.looksLikeTheme}`);
  }
  lines.push('');
  lines.push(`Combinations: ${report.summary?.passedCombinations ?? 0} passed, ${report.summary?.failedCombinations ?? 0} failed, ${report.summary?.combinations ?? 0} total`);
  if (report.summary?.missingScreens?.length) lines.push(`Missing screens: ${report.summary.missingScreens.join(', ')}`);
  if (report.summary?.pngFiles) lines.push(`Compact PNG captures: ${report.summary.pngFiles}`);
  if (report.failures.length) {
    lines.push('');
    lines.push(`Deficiencies (${report.failures.length}):`);
    for (const failure of report.failures.slice(0, 40)) {
      const detail = Array.isArray(failure.detail) ? failure.detail.join(' · ') : failure.detail;
      lines.push(`  - [${failure.id}] ${truncate(detail, 700)}`);
    }
    if (report.failures.length > 40) lines.push(`  - … ${report.failures.length - 40} more`);
  }
  lines.push('');
  lines.push(`RESULT: ${report.summary?.result ?? 'ERROR'}`);
  console.log(lines.join('\n'));
}

main().then((code) => { process.exitCode = code; }).catch((error) => {
  console.error(`verify_redesigned_ui: ${error?.stack ?? error?.message ?? error}`);
  process.exitCode = 2;
});

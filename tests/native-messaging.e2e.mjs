// Disposable-profile Chrome ↔ native host round trip, per platform:
//   - Linux/macOS: the platform setup launcher writes the host launcher and manifest
//     into test-scoped directories. The manifest is copied into the disposable profile's
//     NativeMessagingHosts lookup directory. Nothing outside the scratch tree is touched.
//   - Windows: the file fallback does not exist, so the smoke uses the product's own
//     register_windows into HKCU\Software\Google\Chrome\NativeMessagingHosts — the same
//     key production Chrome reads (Chromium branding falls back to it, per
//     chrome/browser/extensions/api/messaging/launch_context_win.cc). Registry access is
//     limited to a disposable hosted CI runner: the key must be absent beforehand, and
//     cleanup deletes it only when the value still names this run's manifest.
// The optional permission is pregranted in the round-trip fixture so it can run without
// Chrome UI; a second session with the stock manifest proves the permission scope is
// enforced and that the derived unpacked-extension ID matches the browser's own.
import assert from 'node:assert/strict';
import { execFileSync, execSync } from 'node:child_process';
import { copyFile, cp, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

assert.ok(['linux', 'darwin', 'win32'].includes(process.platform), `Unsupported smoke platform: ${process.platform}`);
if (process.platform === 'win32') {
  assert.equal(process.env.GITHUB_ACTIONS, 'true',
    'Windows native registration writes HKCU; run only on a disposable hosted CI runner.');
  assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted',
    'Self-hosted runners are not disposable; the registry write requires a github-hosted runner.');
}
const core = path.join('bin', process.platform === 'win32' ? 'sing-box.exe' : 'sing-box');
assert.ok(existsSync(core), `Missing ${core}; run python scripts/install_core.py first.`);

const PYTHON = process.env.PROXMAN_PYTHON || 'python3';
const HOST = 'com.proxman.helper';
const HOST_FILE = `${HOST}.json`;
const REGISTRY_KEY = `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${HOST}`;
const REGISTRY_SUBKEY = `Software\\Google\\Chrome\\NativeMessagingHosts\\${HOST}`;

function python(script, args = [], options = {}) {
  return execFileSync(PYTHON, ['-c', script, ...args], { encoding: 'utf8', timeout: 30000, ...options }).trim();
}

function derivedId(extensionPath) {
  return python([
    "import sys",
    "sys.path.insert(0, 'scripts')",
    "import setup",
    "print(setup.unpacked_extension_id(sys.argv[1], sys.platform))",
  ].join('\n'), [extensionPath]);
}

// winreg only: FileNotFoundError means the key is absent. Access errors, timeouts and
// malformed data propagate out of the subprocess and fail the test — a catch-all would
// read them as "absent" and licence overwriting a real registration.
function registryValue() {
  const out = python([
    "import json, winreg",
    "try:",
    `    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'${REGISTRY_SUBKEY}')`,
    "except FileNotFoundError:",
    "    print(json.dumps({'present': False, 'value': None}))",
    "else:",
    "    with key:",
    "        try:",
    "            value = winreg.QueryValue(key, '')",
    "        except FileNotFoundError:",
    "            value = None",
    "        print(json.dumps({'present': True, 'value': value}))",
  ].join('\n'));
  return JSON.parse(out);
}

function registryDelete() {
  python(`import winreg\nwinreg.DeleteKey(winreg.HKEY_CURRENT_USER, r'${REGISTRY_SUBKEY}')`);
}

async function launch(profile, extension) {
  return chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    args: [
      `--disable-extensions-except=${extension}`, `--load-extension=${extension}`,
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    ],
    env: process.platform === 'linux'
      ? { ...process.env, XDG_CONFIG_HOME: path.join(profile, 'xdg') }
      : { ...process.env },
  });
}

async function workerId(browser) {
  const worker = browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker');
  return new URL(worker.url()).hostname;
}

// Match setup.py's resolved path, including Windows short-name aliases in TEMP.
const scratch = await realpath(await mkdtemp(path.join(tmpdir(), 'proxman-native-')));
const previousInstallation = path.join(scratch, 'Proxman previous');
const installation = path.join(scratch, 'Proxman alpha');
const extensionCopy = path.join(installation, 'extension');
const profile = path.join(scratch, 'chrome');
const home = path.join(scratch, 'home');
const support = path.join(home, 'Library', 'Application Support');
const stateRoot = process.platform === 'win32' ? path.join(home, 'Proxman')
  : process.platform === 'darwin' ? path.join(support, 'Proxman') : path.join(home, 'proxman');
const manifestDir = process.platform === 'win32' ? path.join(stateRoot, 'native')
  : path.join(process.platform === 'darwin' ? path.join(support, 'Google', 'Chrome') : path.join(home, 'google-chrome'),
    'NativeMessagingHosts');
const launcher = { win32: 'setup-proxman.cmd', darwin: 'setup-proxman.command', linux: 'setup-proxman.sh' }[process.platform];
const setupEnv = { ...process.env, HOME: home, LOCALAPPDATA: home, XDG_CONFIG_HOME: home, PROXMAN_PYTHON: PYTHON };

function runSetup(folder) {
  // cmd.exe is needed by the test runner to model opening the Windows launcher.
  // The working directory deliberately sits outside the extracted package.
  const result = process.platform === 'win32'
    ? execSync(`call "${path.join(path.basename(folder), launcher)}"`,
      { shell: 'cmd.exe', cwd: scratch, env: setupEnv, encoding: 'utf8', timeout: 30000 })
    : execFileSync(path.join(folder, launcher), [],
      { cwd: scratch, env: setupEnv, encoding: 'utf8', timeout: 30000 });
  assert.match(result, /Proxman helper installed for Google Chrome/);
}

let browser;
try {
  await cp('extension', extensionCopy, { recursive: true });
  await Promise.all([
    cp('scripts', path.join(installation, 'scripts'), { recursive: true }),
    cp('companion', path.join(installation, 'companion'), { recursive: true }),
    copyFile(launcher, path.join(installation, launcher)),
    mkdir(path.join(installation, 'bin')).then(() => copyFile(core, path.join(installation, core))),
    mkdir(home),
  ]);
  const manifestPath = path.join(extensionCopy, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.ok(manifest.optional_permissions.includes('nativeMessaging'));
  manifest.optional_permissions = manifest.optional_permissions.filter(value => value !== 'nativeMessaging');
  manifest.permissions.push('nativeMessaging');
  await writeFile(manifestPath, JSON.stringify(manifest));

  if (process.platform === 'win32') {
    assert.equal(registryValue().present, false, `${REGISTRY_KEY} already exists; refusing to touch a real registration.`);
  }

  await cp(installation, previousInstallation, { recursive: true });
  runSetup(previousInstallation);
  const legacyRegistration = JSON.parse(await readFile(path.join(manifestDir, HOST_FILE), 'utf8'));
  assert.deepEqual(legacyRegistration.allowed_origins,
    [`chrome-extension://${derivedId(await realpath(path.join(previousInstallation, 'extension')))}/`]);
  const accountFile = path.join(stateRoot, 'accounts.json');
  assert.equal(existsSync(accountFile), false, 'installation alone must not seed accounts');
  python([
    'import sys',
    'sys.path.insert(0, "scripts")',
    'from start import proxman',
    'store = proxman.Store(sys.argv[1])',
    'route, = store.setup_free_routes()',
    'store.update(route["id"], {"enabled": False})',
  ].join('\n'), [stateRoot], { cwd: previousInstallation });
  const previousAccounts = await readFile(accountFile);

  runSetup(installation);
  const installedLauncher = JSON.parse(await readFile(path.join(manifestDir, HOST_FILE), 'utf8')).path;
  const launcherText = await readFile(installedLauncher, 'utf8');
  const selectedPython = python('import sys; print(sys.executable)');
  assert.ok(launcherText.includes(process.platform === 'win32' ? selectedPython.replaceAll('%', '%%') : selectedPython),
    'the platform launcher must honor the selected Python interpreter');
  runSetup(installation);
  const registration = JSON.parse(await readFile(path.join(manifestDir, HOST_FILE), 'utf8'));
  assert.deepEqual(registration.allowed_origins, [`chrome-extension://${derivedId(await realpath(extensionCopy))}/`]);
  assert.ok(previousAccounts.equals(await readFile(accountFile)), 'upgrading must preserve the account store');
  console.log(`PASS ${process.platform}: the setup launcher upgraded the registration and preserved local accounts.`);
  if (process.platform !== 'win32') {
    const registry = path.join(profile, 'NativeMessagingHosts');
    await mkdir(registry, { recursive: true });
    await copyFile(path.join(manifestDir, HOST_FILE), path.join(registry, HOST_FILE));
  }
  browser = await launch(profile, extensionCopy);
  const id = await workerId(browser);
  assert.deepEqual(registration.allowed_origins, [`chrome-extension://${id}/`],
    'the registered native host must allow the ID Chrome assigned to the fixture');
  const options = await browser.newPage();
  await options.goto(`chrome-extension://${id}/options.html`);
  const granted = await options.evaluate(() => chrome.permissions.contains({ permissions: ['nativeMessaging'] }));
  assert.equal(granted, true, 'the fixture pregrants nativeMessaging');
  const { port, ...status } = await options.evaluate(async () => {
    const { startNativeHelper, stopNativeHelper } = await import(chrome.runtime.getURL('lib/native-helper.js'));
    let diagnostic;
    const runtime = {
      connectNative: name => chrome.runtime.connectNative(name),
      get lastError() {
        const error = chrome.runtime.lastError;
        diagnostic = error?.message;
        return error;
      },
    };
    const { connection, port, token } = await startNativeHelper(runtime, () => {}).catch(error => {
      throw new Error(diagnostic ? `${error.message} Chrome reported: ${diagnostic}` : error.message);
    });
    const url = `http://127.0.0.1:${port}/v1/status`;
    try {
      const denied = await fetch(url);
      const wrong = await fetch(url, { headers: { Authorization: 'Bearer wrong-token' } });
      const response = await fetch(url, { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' });
      const snapshot = await response.json();
      const accounts = snapshot.accounts.map(({ provider, enabled }) => ({ provider, enabled }));
      return { status: response.status, denied: denied.status, wrong: wrong.status, accounts, port };
    } finally {
      await stopNativeHelper(connection);
    }
  });
  assert.deepEqual(status, {
    status: 200, denied: 401, wrong: 401, accounts: [{ provider: 'riseup', enabled: false }],
  });
  await assert.rejects(fetch(`http://127.0.0.1:${port}/v1/status`, { signal: AbortSignal.timeout(3000) }));
  await browser.close();
  browser = null;
  console.log(`PASS ${process.platform}: Chrome started the registered native host, authenticated the helper, and stopped it.`);

  // Stock-manifest session: the optional permission scope is enforced, and the ID
  // setup.py derives from the unpacked path is the one Chrome actually assigns.
  const repoExtension = await realpath('extension');
  browser = await launch(path.join(scratch, 'chrome-stock'), repoExtension);
  const stockId = await workerId(browser);
  assert.equal(stockId, derivedId(repoExtension), 'derived unpacked-extension ID differs from the browser');
  const stock = await browser.newPage();
  await stock.goto(`chrome-extension://${stockId}/options.html`);
  const stockGranted = await stock.evaluate(() => chrome.permissions.contains({ permissions: ['nativeMessaging'] }));
  assert.equal(stockGranted, false, 'nativeMessaging must stay optional until the owner allows it');
  const surface = await stock.evaluate(() => typeof chrome.runtime.connectNative);
  assert.equal(surface, 'undefined', 'Chrome hides the connectNative API surface without the permission');
  const proxyControl = await stock.evaluate(async () => (await chrome.proxy.settings.get({ incognito: false })).levelOfControl);
  assert.notEqual(proxyControl, 'controlled_by_this_extension', 'installing Proxman must leave routing off');
  await browser.close();
  browser = null;
  console.log(`PASS ${process.platform}: the stock extension ID matches and helper permission and routing stay off.`);
} finally {
  try { await browser?.close(); } catch { /* cleanup must still run */ }
  if (process.platform === 'win32') {
    const entry = registryValue();
    const expected = path.join(manifestDir, HOST_FILE);
    if (entry.present && entry.value === expected) {
      registryDelete();
      assert.equal(registryValue().present, false, 'the test-installed registry value was not removed');
    } else if (entry.present) {
      console.error(`WARNING: ${REGISTRY_KEY} holds an unexpected value; left untouched.`);
    }
  }
  await rm(scratch, { recursive: true, force: true });
}

// Durable browser integration test. All destinations are loopback fixtures.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { protonFixture } from './proton.fixture.mjs';
import { observeUi, uiCoverage } from './ui-coverage.mjs';
import { exerciseUi } from './ui-actions.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const artifactDir = process.env.PROXMAN_ARTIFACT_DIR || path.join(root, 'output', 'playwright');
await mkdir(artifactDir, { recursive: true });
const profile = await mkdtemp(path.join(tmpdir(), 'proxman-browser-qa-'));
const controlProfile = await mkdtemp(path.join(tmpdir(), 'proxman-untargeted-'));
const python = process.env.PROXMAN_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const fixture = spawn(python, ['-u', 'tests/browser_fixture.py', '--controlled'], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: fixture.stdout })[Symbol.asyncIterator]();
async function readLine(label, timeout = 10000) {
  let timer;
  try {
    const result = await Promise.race([lines.next(), new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`Browser fixture timed out while ${label}.`)), timeout);
      timer.unref();
    })]);
    if (result.done) throw new Error(`Browser fixture exited while ${label}.`);
    return JSON.parse(result.value);
  } finally {
    clearTimeout(timer);
  }
}
let pairing;
async function control(command) {
  fixture.stdin.write(JSON.stringify(command) + '\n');
  return readLine(`handling ${command.action}`);
}
async function until(callback, label, timeout = 12000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) { if (await callback()) return; await new Promise(resolve => setTimeout(resolve, 100)); }
  throw new Error(`Timed out: ${label}`);
}
// A tab opened by the helper can still be on about:blank when the URL wait is armed, and a
// mocked route can commit before Playwright sees a navigation event — the first version armed
// `waitForURL('**/login?**')` and timed out on a run that passed unchanged on the next.
// The helper's windows.create can resolve to a page Chrome has not committed a URL to yet —
// one run reported `last url:` empty and waited the full timeout while the same navigation
// succeeded on the next run. Wait for any open page whose URL matches instead of trusting the
// page the first `page` event handed us.
async function awaitTab(context, pattern, label, timeout = 45000) {
  const deadline = Date.now() + timeout;
  let seen = [];
  while (Date.now() < deadline) {
    seen = context.pages().map(candidate => { try { return candidate.url(); } catch { return '<closed>'; } });
    for (const candidate of context.pages()) {
      let url = '';
      try { url = candidate.url(); } catch { continue; }
      if (pattern.test(url)) return candidate;
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out: ${label} (open pages: ${seen.join(', ') || 'none'})`);
}
let context, page, nonTarget, incognito, site;
const results = [];
const coverage = uiCoverage();
// Wait until the fixture's form actually has a submit handler: clicking the moment the input
// appears races the render and falls through to a plain GET navigation (no verification page).
async function submitAsHuman(page, label = 'Start using Proton VPN') {
  await page.waitForFunction(() => {
    const form = document.querySelector('form');
    return Boolean(form && typeof form.onsubmit === 'function');
  }, { timeout: 20000 });
  await page.getByRole('button', { name: label }).click();
}
async function check(name, fn) {
  const start = Date.now(); await fn(); results.push({ name, passed: true, milliseconds: Date.now() - start }); console.log(`PASS ${name}`);
}
async function launch() {
  const extension = path.join(root, 'extension');
  const browserContext = await chromium.launchPersistentContext(profile, {
    headless: true, ...(process.env.PROXMAN_CHROME_EXECUTABLE ? { executablePath: process.env.PROXMAN_CHROME_EXECUTABLE } : { channel: 'chromium' }),
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1'], viewport: { width: 1280, height: 960 }
  });
  await observeUi(browserContext);
  await browserContext.addInitScript(() => {
    if (location.protocol === 'chrome-extension:' && location.pathname === '/options.html') {
      // Chromium's permission dialog is browser chrome. Drive both results at that boundary.
      chrome.permissions.request = async request => {
        globalThis.fixturePermissionRequest = request;
        return globalThis.fixtureAllowNative === true;
      };
    }
  });
  return browserContext;
}
async function command(message) {
  const response = await page.evaluate(message => chrome.runtime.sendMessage(message), message);
  if (!response.ok) throw new Error(response.error);
  return response.value;
}
try {
  // OpenSSL has its own 30-second timeout during startup. Control calls do not generate certificates.
  pairing = await readLine('starting up', 45000);
  context = await launch();
  let worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const extensionId = new URL(worker.url()).hostname;
  page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/options.html`);
  assert.match(await page.locator('body').ariaSnapshot(), /Set up Proxman/);
  await check('routing cannot be enabled before pairing', async () => {
    const enabled = page.getByRole('checkbox', { name: 'Enable routing' });
    await enabled.click();
    await until(async () => !(await enabled.isChecked()), 'unpaired routing gate');
    assert.match(await page.locator('#notice').innerText(), /Pair/i);
    assert.equal((await command({ type: 'state' })).config.enabled, false);
  });
  await check('pairing rejects a wrong token and accepts the authenticated helper', async () => {
    await page.getByText('Manual helper connection', { exact: true }).click();
    await page.getByRole('textbox', { name: 'Pairing token' }).fill('x'.repeat(43));
    await page.getByRole('spinbutton', { name: 'Helper port' }).fill(String(pairing.port));
    await page.getByRole('button', { name: 'Pair helper', exact: true }).click();
    await until(async () => (await page.locator('#notice').innerText()).includes('token'), 'wrong-token error');
    await page.getByRole('textbox', { name: 'Pairing token' }).fill(pairing.token);
    await page.getByRole('button', { name: 'Pair helper', exact: true }).click();
    await until(async () => (await command({ type: 'state' })).snapshot?.accounts.filter(a => a.healthy).length === 2, 'healthy fixture pool');
    await command({ type: 'refresh' });
  });
  await check('account UI imports, disables and removes a WireGuard profile', async () => {
    await page.getByText('Import an account manually', { exact: true }).click();
    await page.locator('#provider').selectOption('wireguard');
    await page.locator('#account-name').fill('Imported WireGuard fixture');
    await page.locator('#region').fill('Fixture territory');
    const key = Buffer.from(Array.from({ length: 32 }, (_, n) => n)).toString('base64');
    const config = `[Interface]\nPrivateKey=${key}\nAddress=10.2.0.2/32\nDNS=10.2.0.1\n[Peer]\nPublicKey=${key}\nAllowedIPs=0.0.0.0/0\nEndpoint=192.0.2.1:51820\n`;
    const file = path.join(profile, 'fixture.conf'); await writeFile(file, config);
    const wireguardPicker = page.waitForEvent('filechooser');
    await page.getByText('WireGuard configuration file', { exact: true }).click();
    await (await wireguardPicker).setFiles(file);
    await page.getByRole('button', { name: 'Add account', exact: true }).click();
    const accountRow = page.locator('article.account').filter({ hasText: 'Imported WireGuard fixture' });
    await accountRow.waitFor();
    assert.match(await accountRow.innerText(), /Fixture territory/);
    await accountRow.getByRole('button', { name: 'Disable', exact: true }).click();
    await accountRow.getByRole('button', { name: 'Enable', exact: true }).waitFor();
    const disabled = (await command({ type: 'state' })).snapshot.accounts.find(a => a.name === 'Imported WireGuard fixture');
    assert.ok(disabled);
    await until(async () => (await command({ type: 'state' })).config.disabledAccounts.includes(disabled.id), 'disabledAccounts write');
    await accountRow.getByRole('button', { name: 'Enable', exact: true }).click();
    await accountRow.getByRole('button', { name: 'Disable', exact: true }).waitFor();
    await until(async () => !(await command({ type: 'state' })).config.disabledAccounts.includes(disabled.id), 'disabledAccounts clear');
    await accountRow.getByRole('button', { name: 'Remove', exact: true }).click();
    await until(async () => !(await command({ type: 'state' })).snapshot.accounts.some(a => a.name === 'Imported WireGuard fixture'), 'profile removal');
  });
  await check('site-rule UI enables mandatory PAC and browser privacy settings', async () => {
    await page.locator('#rule-account').selectOption('auto');
    await page.getByRole('textbox', { name: 'Domain or URL' }).fill('route.test');
    await page.getByRole('button', { name: 'Add rule', exact: true }).click();
    await until(async () => (await command({ type: 'state' })).config.rules.some(r => r.domain === 'route.test'), 'saved rule');
    await page.getByRole('checkbox', { name: 'Enable routing' }).check();
    await until(async () => (await command({ type: 'state' })).config.enabled, 'routing enabled');
    const settings = await page.evaluate(async () => ({ proxy: await chrome.proxy.settings.get({}), rtc: await chrome.privacy.network.webRTCIPHandlingPolicy.get({}), prediction: await chrome.privacy.network.networkPredictionEnabled.get({}) }));
    assert.equal(settings.proxy.levelOfControl, 'controlled_by_this_extension');
    assert.equal(settings.proxy.value.pacScript.mandatory, true);
    assert.equal(settings.rtc.value, 'disable_non_proxied_udp');
    assert.equal(settings.prediction.value, false);
  });
  site = await context.newPage();
  await check('selected site reaches the first actual SOCKS gateway', async () => {
    await site.goto('http://route.test/first');
    assert.equal(JSON.parse(await site.locator('body').innerText()).gateway, 'first');
  });
  await check('upgrade clears old inheritable settings after installing profile-only replacements', async () => {
    const oldPac = `function FindProxyForURL(url, host) { return 'SOCKS5 127.0.0.1:${pairing.accounts[0].port}'; }`;
    await page.evaluate(async data => {
      await chrome.proxy.settings.set({ value: { mode: 'pac_script', pacScript: { data, mandatory: true } }, scope: 'regular' });
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp', scope: 'regular' });
      await chrome.privacy.network.networkPredictionEnabled.set({ value: false, scope: 'regular' });
    }, oldPac);
    await command({ type: 'refresh' });
    await site.goto('http://route.test/migrated');
    assert.equal(JSON.parse(await site.locator('body').innerText()).gateway, 'first');
    // The following incognito check must still fail DNS resolution, demonstrating
    // that the old inheritable proxy did not survive migration.
  });
  await check('incognito does not inherit targeted profile routing', async () => {
    assert.deepEqual((await command({ type: 'state' })).incognito, { allowed: false, active: false, error: '' });
    incognito = await context.browser().newContext();
    const privatePage = await incognito.newPage();
    await assert.rejects(privatePage.goto('http://route.test/incognito-isolation'), /ERR_NAME_NOT_RESOLVED/);
    const observed = await control({ action: 'status' });
    assert.equal(observed.requests.some(requests => requests.includes('/incognito-isolation')), false);
    await incognito.close(); incognito = null;
  });
  await check('Chrome Incognito opt-in routes private requests and can be revoked', async () => {
    // Chrome DISABLES a command-line-loaded extension the moment its Incognito permission
    // changes and never re-enables it in that session (developerPrivate state stays DISABLED,
    // the worker dies, extension pages error with ERR_BLOCKED_BY_CLIENT). The opt-in itself is
    // persisted in the profile: relaunching the same disposable profile comes back ENABLED with
    // the permission applied. The real opt-in therefore needs a controlled restart after each
    // toggle — exactly what a user's browser restart does, and harmless to the fixture because
    // pairing, rules and routing config live in the profile's extension storage.
    const reopenOptions = async () => {
      page = await context.newPage();
      await page.goto(`chrome-extension://${extensionId}/options.html`);
    };
    const restartBrowser = async () => {
      await context.close();
      context = await launch();
      worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
      assert.equal(new URL(worker.url()).hostname, extensionId, 'same profile keeps the same extension ID');
      await reopenOptions();
      site = await context.newPage();
    };
    const openDetails = async () => {
      const details = await context.newPage();
      await details.goto(`chrome://extensions/?id=${extensionId}`);
      return details;
    };
    const waitForIncognito = async expected => {
      await until(async () => {
        try {
          const { incognito } = await command({ type: 'state' });
          return incognito.allowed === expected && incognito.active === expected;
        } catch { return false; }
      }, `Incognito permission ${expected ? 'applied' : 'revoked'}`, 20000);
    };
    // A restart boots the worker with a blocking PAC; the live routes only exist once the
    // helper snapshot has been polled and both gateways re-probed healthy. Every continuation
    // after a restart — private or regular — must wait for that, or the next navigation races
    // the still-empty PAC (the Linux staged run lost the 451 retry to exactly this).
    const waitForGateways = async () => {
      await until(async () => {
        try {
          const { snapshot } = await command({ type: 'state' });
          return (snapshot?.accounts || []).filter(account => account.healthy).length >= 2;
        } catch { return false; }
      }, 'both gateways healthy after restart', 30000);
    };
    let details = await openDetails();
    let privateWindow;
    try {
      await coverage.collect(page);
      await details.locator('#allow-incognito').locator('cr-toggle').click({ timeout: 10000 });
      await restartBrowser();
      await waitForIncognito(true);
      await waitForGateways();
      await until(async () => /Incognito routing is on/.test(await page.locator('#incognito-status').innerText()),
        'Incognito status copy rendered');
      const privateSettings = await page.evaluate(async () => ({
        proxy: await chrome.proxy.settings.get({ incognito: true }),
        rtc: await chrome.privacy.network.webRTCIPHandlingPolicy.get({ incognito: true }),
        prediction: await chrome.privacy.network.networkPredictionEnabled.get({ incognito: true })
      }));
      assert.equal(privateSettings.proxy.value.pacScript.mandatory, true);
      assert.equal(privateSettings.proxy.incognitoSpecific, true);
      assert.equal(privateSettings.rtc.value, 'disable_non_proxied_udp');
      assert.equal(privateSettings.prediction.value, false);
      privateWindow = await page.evaluate(async () => {
        const window = await chrome.windows.create({ incognito: true, url: 'http://route.test/incognito-opted-in' });
        return window.id;
      });
      await until(async () => (await control({ action: 'status' })).requests[0].includes('/incognito-opted-in'), 'Incognito request reached the SOCKS gateway');
      const popup = await context.newPage();
      // Same substitution pattern as the regular popup checks: replace only Chrome's
      // active-tab answer, pointing at the private tab — the spanning extension really
      // can see it while opted in, so the incognito flag on the tab object is genuine.
      await popup.addInitScript(privateUrl => {
        const query = chrome.tabs.query.bind(chrome.tabs);
        chrome.tabs.query = async () => (await query({})).filter(tab => tab.url === privateUrl);
      }, 'http://route.test/incognito-opted-in');
      await popup.goto(`chrome-extension://${extensionId}/popup.html`);
      await until(async () => /Enable routing for this profile/.test(await popup.locator('#enable-label').innerText()),
        'private popup names the profile on the shared toggle');
      await until(async () => {
        const route = await popup.locator('#route').innerText();
        return route.length > 0 && !/unavailable|does not control/i.test(route);
      }, 'private popup renders its route');
      assert.equal(await popup.locator('#add').isEnabled(), false, 'no rule editing from a private tab');
      assert.equal(await popup.locator('#next').isEnabled(), false, 'no retries from a private tab');
      assert.equal(await popup.locator('#reset').isEnabled(), false, 'no rotation reset from a private tab');
      await coverage.collect(popup);
      await popup.close();
      await page.getByRole('checkbox', { name: 'Enable routing' }).uncheck();
      await until(async () => !(await command({ type: 'state' })).config.enabled, 'routing disabled in both scopes');
      assert.equal((await command({ type: 'state' })).incognito.active, false);
      assert.notEqual(await page.evaluate(async () => (await chrome.proxy.settings.get({ incognito: true })).levelOfControl), 'controlled_by_this_extension');
      await page.getByRole('checkbox', { name: 'Enable routing' }).check();
      await waitForIncognito(true);
      await page.evaluate(id => chrome.windows.remove(id), privateWindow);
      privateWindow = undefined;
      await details.close().catch(() => {});
      details = await openDetails();
      await coverage.collect(page);
      await details.locator('#allow-incognito').locator('cr-toggle').click({ timeout: 10000 });
      await restartBrowser();
      await waitForIncognito(false);
      await waitForGateways();
      await until(async () => {
        try {
          await site.goto('http://route.test/after-revoke', { timeout: 5000 });
          return JSON.parse(await site.locator('body').innerText()).gateway === 'first';
        } catch { return false; }
      }, 'regular request reaches the first gateway after revoke', 30000);
      await until(async () => /Incognito is off/.test(await page.locator('#incognito-status').innerText()), 'Incognito status after revoke');
    } finally {
      if (privateWindow !== undefined) await page.evaluate(id => chrome.windows.remove(id), privateWindow).catch(() => {});
      await details.close().catch(() => {});
    }
  });
  await check('a separate browser without Proxman keeps its own direct route', async () => {
    nonTarget = await chromium.launchPersistentContext(controlProfile, {
      headless: true,
      ...(process.env.PROXMAN_NONTARGET_CHROME_EXECUTABLE || process.env.PROXMAN_CHROME_EXECUTABLE ? { executablePath: process.env.PROXMAN_NONTARGET_CHROME_EXECUTABLE || process.env.PROXMAN_CHROME_EXECUTABLE } : { channel: 'chromium' }),
      args: ['--disable-extensions', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1']
    });
    const otherPage = await nonTarget.newPage();
    await assert.rejects(otherPage.goto('http://route.test/other-browser-isolation'), /ERR_NAME_NOT_RESOLVED/);
    await otherPage.close();
    const directPage = await nonTarget.newPage();
    await directPage.goto(`http://127.0.0.1:${pairing.directPort}/untargeted-direct`);
    assert.equal(JSON.parse(await directPage.locator('body').innerText()).gateway, 'first');
    const observed = await control({ action: 'status' });
    assert.equal(observed.requests.some(requests => requests.includes('/other-browser-isolation')), false);
  });
  await check('HTTP 451 automatically rotates and reloads through the second gateway', async () => {
    await control({ action: 'status-code', index: 0, value: 451 });
    await site.goto('http://route.test/geo-blocked').catch(() => {});
    await until(async () => { try { return JSON.parse(await site.locator('body').innerText()).gateway === 'second'; } catch { return false; } }, 'automatic 451 retry');
    assert.equal((await command({ type: 'state' })).rotations['route.test'].excluded.length, 1);
    await control({ action: 'status-code', index: 0, value: 200 });
    await command({ type: 'reset' });
  });
  await check('stale client settings cannot erase a newer site rule', async () => {
    const stale = await command({ type: 'state' });
    await command({ type: 'save', revision: stale.revision, config: { ...stale.config, rules: [...stale.config.rules, { domain: 'second.test', accountId: 'auto' }] } });
    const result = await page.evaluate(message => chrome.runtime.sendMessage(message), { type: 'save', revision: stale.revision, config: { ...stale.config, mode: 'global' } });
    assert.equal(result.ok, false); assert.match(result.error, /changed/);
    assert.equal((await command({ type: 'state' })).config.rules.length, 2);
  });
  await check('real failed health probes remove all gateways and matched traffic blocks', async () => {
    await control({ action: 'fail', index: 0, value: true }); await control({ action: 'fail', index: 1, value: true });
    await until(async () => (await control({ action: 'status' })).snapshot.accounts.every(a => !a.healthy), 'failed health results');
    await command({ type: 'refresh' });
    await assert.rejects(site.goto('http://route.test/all-down'), /ERR_PROXY_CONNECTION_FAILED|ERR_SOCKS_CONNECTION_FAILED/);
    await page.locator('#fallback').selectOption('direct');
    await until(async () => (await command({type:'state'})).config.fallback === 'direct', 'direct fallback saved');
    await assert.rejects(site.goto('http://route.test/direct-fallback'), /ERR_NAME_NOT_RESOLVED/);
    await page.locator('#fallback').selectOption('block');
    await until(async () => (await command({type:'state'})).config.fallback === 'block', 'blocking fallback saved');
    await page.locator('#diagnosis-add-provider').click();
    await until(async () => (await command({type:'state'})).snapshot.accounts.some(a => a.provider === 'riseup'), 'diagnosis adds its recommended provider');
  });
  await check('recovered gateway rejoins the pool and restores the route', async () => {
    await control({ action: 'fail', index: 1, value: false });
    await until(async () => (await control({ action: 'status' })).snapshot.accounts[1].healthy, 'gateway recovery');
    await command({ type: 'refresh' }); await site.goto('http://route.test/recovered');
    assert.equal(JSON.parse(await site.locator('body').innerText()).gateway, 'second');
  });
  await check('browser-wide mode routes an unlisted CDN domain', async () => {
    await page.locator('#mode').selectOption('global');
    await until(async () => (await command({type:'state'})).config.mode === 'global', 'global mode saved');
    await site.goto('http://cdn.unlisted.test/media');
    assert.equal(JSON.parse(await site.locator('body').innerText()).gateway, 'second');
    await site.goto(`http://127.0.0.1:${pairing.directPort}/loopback`);
    assert.equal(JSON.parse(await site.locator('body').innerText()).gateway, 'first');
    const otherPage = nonTarget.pages()[0];
    await assert.rejects(otherPage.goto('http://cdn.unlisted.test/non-target-global'), /ERR_NAME_NOT_RESOLVED/);
    const observed = await control({ action: 'status' });
    assert.equal(observed.requests.some(requests => requests.includes('/non-target-global')), false);
  });
  await check('browser restart preserves configuration and restores live helper health', async () => {
    await coverage.collect(page);
    await context.close(); context = await launch();
    worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    page = await context.newPage(); await page.goto(`chrome-extension://${extensionId}/options.html`);
    await until(async () => (await command({ type: 'state' })).snapshot?.accounts.some(a => a.healthy), 'post-restart helper refresh');
    assert.equal((await command({ type: 'state' })).config.mode, 'global');
  });
  await check('rule export omits credentials and import leaves routing disabled', async () => {
    const downloadPromise = page.waitForEvent('download');
    await page.locator('#export').click();
    const download = await downloadPromise;
    assert.equal(download.suggestedFilename(), 'proxman-rules.json');
    const chunks = [];
    for await (const chunk of await download.createReadStream()) chunks.push(chunk);
    const bytes = Buffer.concat(chunks);
    assert.equal(bytes.includes(pairing.token), false);
    assert.ok(JSON.parse(bytes).config.rules.some(rule => rule.domain === 'route.test'));
    const importPicker = page.waitForEvent('filechooser');
    await page.getByText('Import rules', { exact: true }).click();
    await (await importPicker).setFiles({name:'invalid.json', mimeType:'application/json', buffer:Buffer.from('{')});
    await until(async () => await page.locator('#notice.error').isVisible(), 'invalid import error');
    await page.locator('#import').setInputFiles({name:'valid.json', mimeType:'application/json', buffer:bytes});
    await until(async () => !(await command({ type: 'state' })).config.enabled, 'import disables routing');
    await page.locator('#mode').selectOption('sites');
    await until(async () => (await command({type:'state'})).config.mode === 'sites', 'site mode saved');
  });
  await check('disabled routing releases browser proxy and privacy ownership', async () => {
    const settings = await page.evaluate(async () => ({ proxy: await chrome.proxy.settings.get({}), rtc: await chrome.privacy.network.webRTCIPHandlingPolicy.get({}), prediction: await chrome.privacy.network.networkPredictionEnabled.get({}) }));
    for (const setting of Object.values(settings)) assert.notEqual(setting.levelOfControl, 'controlled_by_this_extension');
    assert.equal(settings.proxy.value.mode, 'system');
    // The popup renders the same disabled state over the worker wires, and a command error
    // must clear after a later success — a notice that stuck was the defect this guards.
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);
    await until(async () => (await popup.locator('#route').innerText()) === 'Routing is off.', 'popup route render');
    assert.equal(await popup.locator('#enabled').isChecked(), false);
    assert.match(await popup.locator('#pool').innerText(), /available/);
    // A popup tab is the active tab of its own window: chrome-extension:// is not a routable
    // domain, so the site hint falls back and the per-site actions stay disabled.
    assert.equal(await popup.locator('#site').innerText(), 'Open a website to add a rule');
    assert.equal(await popup.locator('#add').isEnabled(), false);
    assert.equal(await popup.locator('#next').isEnabled(), false);
    assert.equal(await popup.locator('#notice').isHidden(), true);
    // Bump the revision outside the popup so its next save fails the staleness check.
    const fresh = await command({ type: 'state' });
    await command({ type: 'save', revision: fresh.revision, config: fresh.config });
    await popup.locator('#enabled').click();
    await until(async () => !(await popup.locator('#notice').isHidden()), 'popup error notice');
    await popup.locator('#reset').click();
    await until(async () => await popup.locator('#notice').isHidden(), 'popup notice clears after a successful command');
    await coverage.collect(popup);
    await popup.close();
  });
  await check('unauthorized Proton tabs receive no automation or credentials', async () => {
    await context.route('https://account.protonvpn.com/**', route => route.fulfill({ contentType: 'text/html', body: protonFixture(new URL(route.request().url()).pathname) }));
    const unrelated = await context.newPage();
    await unrelated.goto('https://account.protonvpn.com/signup?plan=free');
    await unrelated.waitForTimeout(1600);
    assert.equal(await unrelated.locator('#email').inputValue(), '');
    assert.equal(await unrelated.locator('#proxman-setup-status').count(), 0);
    await unrelated.close();
  });
  await check('authorized signup pauses for a human then sets password and imports WireGuard automatically', async () => {
    const signupUrl = /^https:\/\/account\.protonvpn\.com\/signup\?/;
    const signup = route => route.fulfill({ contentType: 'text/html', body: protonFixture('/signup', { optionalPaymentOffer: true }) });
    await context.route(signupUrl, signup);
    await page.getByText('Set up Proton automatically', { exact: true }).click();
    await page.locator('#proton-mode').selectOption('create');
    const createEmail = page.getByLabel('Recovery email address', { exact: true });
    assert.match(await page.locator('#proton-mode-help').textContent(), /non-Proton.*Proxman.*submit/i);
    const before = (await command({type:'state'})).proton;
    await createEmail.fill('');
    await page.getByRole('button', { name: 'Authorize Proton setup' }).click();
    assert.match(await page.locator('#proton-feedback').textContent(), /Enter a recovery email address/);
    assert.equal((await command({type:'state'})).proton?.id, before?.id);
    await createEmail.fill('person@example.test');
    await page.locator('#proton-name').fill('Automated Proton fixture');
    await page.getByRole('button', { name: 'Authorize Proton setup' }).click();
    const setupPage = await awaitTab(context, /^https:\/\/account\.protonvpn\.com\//, 'authorized Proton tab');
    // The submit press is the human's (Proton ToS): the extension fills the form and stops there.
    await setupPage.locator('#email').waitFor({ timeout: 20000 });
    await until(async () => await setupPage.locator('html').getAttribute('data-continued-free') === 'true',
      'the explicit Free option dismisses the offer without entering payment info');
    await context.unroute(signupUrl, signup);
    // Prefill is asynchronous. Wait for the supplied address. The optional paid-plan copy on this
    // page must not block the payment-free form.
    await until(async () => (await setupPage.locator('#email').inputValue()) === 'person@example.test',
      'the saved email is prefilled');
    assert.equal(await setupPage.locator('#email').inputValue(), 'person@example.test', 'the saved email is prefilled');
    assert.equal(await setupPage.evaluate(() => localStorage.getItem('submissions')), null,
      'automation must never submit the signup itself');
    await until(async () => (await command({ type: 'state' })).proton?.stage === 'signup', 'prefilled signup checkpoint');
    await setupPage.getByRole('button', { name: 'Start using Proton VPN' }).click();
    await setupPage.getByRole('heading', { name: 'Human verification' }).waitFor({ timeout: 20000 });
    await until(async () => (await command({ type: 'state' })).proton?.stage === 'verification', 'human checkpoint');
    assert.equal(await setupPage.evaluate(() => localStorage.getItem('submissions')), '1');
    await setupPage.waitForTimeout(1500);
    assert.equal(await setupPage.locator('#code').inputValue(), '');
    assert.equal((await command({ type: 'state' })).config.enabled, false);
    await setupPage.locator('#code').fill('123456');
    await page.locator('#proton-focus').click();
    await until(async () => await setupPage.evaluate(() => !document.hidden), 'focus restores the authorized provider tab');
    await page.locator('#proton-resume').click();
    await until(async () => (await command({type:'state'})).proton.attempt > 0, 'Resume increments the active attempt');
    await setupPage.waitForTimeout(1200);
    assert.equal(await setupPage.locator('#code').inputValue(), '123456');
    assert.equal(await setupPage.evaluate(() => localStorage.getItem('submissions')), '1');
    await setupPage.getByRole('button', { name: 'Simulate completed verification' }).click();
    await until(async () => (await command({ type: 'state' })).proton?.stage === 'complete', 'automatic configuration import', 22000);
    const state = await command({ type: 'state' });
    assert.ok(state.snapshot.accounts.some(a => a.name === 'Automated Proton fixture'));
    const saved = await command({ type: 'proton-credentials', id: state.proton.id });
    assert.equal(await setupPage.evaluate(() => localStorage.getItem('passwordApplied')), saved.password);
    assert.match(await setupPage.evaluate(() => localStorage.getItem('generatedName')), /^proxman-/);
    const browserStore = await page.evaluate(() => chrome.storage.local.get(null));
    const sessionStore = await page.evaluate(() => chrome.storage.session.get(null));
    assert.equal(JSON.stringify([browserStore, sessionStore]).includes(saved.password), false);
    assert.equal(JSON.stringify(await command({ type: 'export' })).includes(saved.password), false);
    assert.equal(state.config.enabled, false);
    // Leave this completed tab open. The next Authorize press must start a new job.
  });
  await check('existing-account setup waits for login then generates and imports without changing its password', async () => {
    const previous = (await command({ type: 'state' })).proton;
    await page.locator('#proton-mode').selectOption('existing');
    assert.match(await page.locator('#proton-mode-help').textContent(), /existing Proton account.*password in the Proton tab/i);
    const existingEmail = page.getByLabel('Account email address', { exact: true });
    await existingEmail.fill('');
    await page.getByRole('button', { name: 'Authorize Proton setup' }).click();
    assert.match(await page.locator('#proton-feedback').textContent(), /Enter the email address/);
    assert.equal((await command({ type: 'state' })).proton.id, previous.id);
    await existingEmail.fill('existing@example.test');
    await page.locator('#proton-name').fill('Existing Proton fixture');
    await command({ type: 'disconnect-helper' });
    await page.getByRole('button', { name: 'Authorize Proton setup' }).click();
    await page.locator('#proton-helper-link').waitFor({ state: 'visible' });
    assert.match(await page.locator('#proton-feedback').textContent(), /Start or reconnect the local helper/);
    await page.locator('#proton-helper-link').click();
    assert.equal(new URL(page.url()).hash, '#quick-setup');
    assert.equal((await command({ type: 'state' })).proton.id, previous.id);
    await command({ type: 'pair', port: pairing.port, token: pairing.token });
    await page.getByRole('button', { name: 'Authorize Proton setup' }).click();
    const target = await awaitTab(context, /\/login\?/, 'existing-account login page');
    const started = (await command({ type: 'state' })).proton;
    assert.notEqual(started.id, previous.id);
    assert.equal(started.tabId, previous.tabId, 'the finished setup tab is reused for the new authorization');
    await until(async () => (await command({type:'state'})).proton.stage === 'login','existing login checkpoint');
    // D20: the saved address is filled and "Sign in" is pressed by automation. Before the fixture had
    // a login view, nothing exercised that branch — the check jumped to /downloads and a broken
    // email/Sign-in step would still have passed.
    await until(async () => await target.evaluate(() => localStorage.getItem('loginEmail')) === 'existing@example.test',
      'the saved address is submitted by automation');
    await until(async () => (await command({ type: 'state' })).proton.pausePoint === 'password',
      'the password step is published as the pause point');
    const savedId=(await command({type:'state'})).proton.id;
    assert.equal((await command({type:'proton-credentials',id:savedId})).password,'');
    await target.route('https://account.protonvpn.com/downloads', route =>
      route.fulfill({ contentType: 'text/html', body: protonFixture('/downloads', { nativeWireGuardDialog: true }) }));
    await target.goto('https://account.protonvpn.com/downloads');
    await until(async () => (await command({type:'state'})).proton.stage === 'complete','existing-account import',18000);
    assert.equal(await target.evaluate(() => localStorage.getItem('generatedServer')), 'NL-FREE#1');
    await target.close();
  });
  await check('cancelling setup revokes automation while preserving the verification page', async () => {
    await command({type:'proton-start',email:'cancel@example.test',name:'Cancelled fixture'});
    const target = await awaitTab(context, /\/signup\?/, 'cancelled-fixture signup page');
    await target.locator('#email').waitFor({timeout:16000});
    await submitAsHuman(target);   // the human's press
    await target.getByRole('heading',{name:'Human verification'}).waitFor({timeout:16000});
    await target.locator('#proxman-setup-status').waitFor();
    await coverage.clickInjected(target, '#proxman-setup-status', 'Stop automation',
      () => until(async () => (await command({type:'state'})).proton.stage === 'attention', 'Stop automation pauses this job'));
    await page.locator('#proton-cancel').click();
    await until(async () => (await command({type:'state'})).proton.stage === 'cancelled', 'Cancel revokes authorization');
    await target.getByRole('button',{name:'Simulate completed verification'}).click();
    await target.waitForTimeout(1500);
    assert.equal((await command({type:'state'})).proton.stage,'cancelled');
    assert.equal(await target.getByRole('button',{name:'Choose my own password'}).count(),1);
    await target.close();
  });
  await check('a paid recommended server stops before any configuration is generated', async () => {
    await context.route('https://account.protonvpn.com/**',route=>route.fulfill({contentType:'text/html',body:protonFixture(new URL(route.request().url()).pathname).replaceAll('NL-FREE#1','NL-PLUS#1')}));
    await command({type:'proton-start',mode:'existing',email:'paid@example.test',name:'Paid guard fixture'});
    const target = await awaitTab(context, /\/login\?/, 'paid-guard login page');
    await target.goto('https://account.protonvpn.com/downloads');
    await target.evaluate(()=>localStorage.removeItem('generatedName'));
    await until(async () => (await command({type:'state'})).proton.stage === 'attention','free-server guard');
    assert.equal(await target.evaluate(()=>localStorage.getItem('generatedName')),null);
    await command({type:'proton-cancel'});await target.close();
  });
  await check('a required payment form ends the Proton attempt and offers fresh authorization', async () => {
    const downloadsUrl = 'https://account.protonvpn.com/downloads';
    const freeDownloads = route => route.fulfill({ contentType: 'text/html', body: protonFixture('/downloads') });
    for (const [method, field] of [
      ['card', '<label>Card number <input id="payment" name="cardnumber" autocomplete="cc-number" required></label>'],
      ['wallet', '<label>Payment method <select id="payment" name="paymentMethod" required><option value="">Choose</option><option>PayPal</option></select></label>'],
    ]) {
      const checkout = route => route.fulfill({ contentType: 'text/html', body: `
        <!doctype html><title>Payment required</title><h1>Payment required</h1>
        <aside><button id="unrelated-dismiss" type="button" onclick="this.dataset.clicked='true'">Not now</button></aside><form>
        ${field}<label>Verification code <input autocomplete="one-time-code"></label>
        <a role="button" href="#offer-link-clicked">Continue with the free plan</a>
        <button id="checkout" type="button" onclick="this.dataset.clicked='true'">Pay now</button></form>` });
      await context.route(downloadsUrl, freeDownloads);
      await context.route(downloadsUrl, checkout);
      const name = `Payment gate fixture ${method}`;
      let target;
      try {
        await command({type:'proton-start', mode:'existing', email:'payment@example.test', name});
        target = await awaitTab(context, /\/login\?/, `${method} payment-test Proton tab`);
        await target.goto(downloadsUrl);
        await until(async () => (await command({type:'state'})).proton.stage === 'payment-required', `terminal ${method} payment status`);
        assert.equal(await target.locator('#payment').inputValue(), '');
        assert.equal(await target.locator('#checkout').getAttribute('data-clicked'), null);
        assert.equal(await target.locator('#unrelated-dismiss').getAttribute('data-clicked'), null);
        assert.equal(new URL(target.url()).hash, '');
        if (!await page.locator('#proton-status').isVisible()) await page.locator('#proton-panel summary').click();
        await until(async () => /stopped.*payment information/i.test(await page.locator('#proton-status').innerText()), 'payment notice in settings');
        assert.equal(await page.locator('#proton-resume').isVisible(), false);
        assert.equal(await page.locator('#proton-cancel').isVisible(), false);
        assert.equal(await page.locator('#proton-authorize').isEnabled(), true);
        await assert.rejects(command({type:'proton-resume'}), /No active authorization/);
        await context.unroute(downloadsUrl, checkout);
        await target.reload();
        await target.locator('#certificate-device-name').waitFor();
        assert.equal(await target.locator('#certificate-device-name').inputValue(), '');
        const state = await command({type:'state'});
        assert.equal(state.proton.stage, 'payment-required');
        assert.equal(state.proton.pausePoint, null);
        assert.equal(state.snapshot.accounts.some(account => account.name === name), false);
      } finally {
        await context.unroute(downloadsUrl, checkout);
        await context.unroute(downloadsUrl, freeDownloads);
        await target?.close();
      }
    }
  });
  await check('a refused signup submission is reported once and never resubmitted', async () => {
    const pattern = 'https://account.protonvpn.com/**';
    const route = (r, request = r.request()) => r.fulfill({ contentType: 'text/html', body: protonFixture(new URL(request.url()).pathname, { refuseSignup: true, countKey: 'refusedSubmissions' }) });
    await context.route(pattern, route);
    await command({ type:'proton-start', email:'refused@example.test', name:'Refused fixture' });
    const target = await awaitTab(context, /\/signup\?/, 'signup page');
    const submissions = () => target.evaluate(() => localStorage.getItem('refusedSubmissions'));
    await target.locator('#email').waitFor({ timeout: 20000 });
    assert.equal(await target.evaluate(() => localStorage.getItem('refusedSubmissions')), null,
      'automation must never submit the signup itself');
    await submitAsHuman(target);   // the human's press
    await until(async () => await submissions() === '1', 'single human submission', 30000);
    // The stall clock starts on this submit, so the report arrives one SIGNUP_STALL_MS later.
    await until(async () => (await command({type:'state'})).proton.stage === 'unconfirmed', 'refused submission reported', 40000);
    await target.waitForTimeout(3000);
    assert.equal(await submissions(), '1', 'a refused signup must never be resubmitted');
    assert.equal(await target.locator('#proxman-setup-status').count(), 1);
    const state = await command({ type: 'state' });
    assert.equal(state.proton.stage, 'unconfirmed', 'a refusal is not a stop: the setup keeps watching');
    assert.equal(state.snapshot.accounts.some(a => a.name === 'Refused fixture'), false);
    await command({type:'proton-cancel'});
    await target.close();
    await context.unroute(pattern, route);
  });
  await check('an unsubmitted signup is never a refusal, and a submission Proton confirms late continues without a Resume', async () => {
    const pattern = 'https://account.protonvpn.com/**';
    const route = (r, request = r.request()) => r.fulfill({ contentType: 'text/html', body: protonFixture(new URL(request.url()).pathname, { refuseSignup: true, countKey: 'lateSubmissions', lateVerifyMs: 30000 }) });
    await context.route(pattern, route);
    await command({ type:'proton-start', email:'late@example.test', name:'Late fixture' });
    const target = await awaitTab(context, /\/signup\?/, 'signup page');
    const stage = async () => (await command({ type: 'state' })).proton?.stage;
    await target.locator('#email').waitFor({ timeout: 20000 });
    // A filled form nobody has submitted is waiting for the human, not a refusal: it must survive
    // longer than SIGNUP_STALL_MS (20 s) without being reported as a stall.
    await target.waitForTimeout(24000);
    assert.equal(await stage(), 'signup', 'an unsubmitted form must never be reported as a stall');
    assert.equal(await target.evaluate(() => localStorage.getItem('lateSubmissions')), null,
      'automation must never submit the signup itself');
    const attempt = (await command({ type: 'state' })).proton.attempt;
    await submitAsHuman(target);
    await until(async () => await stage() === 'unconfirmed', 'unconfirmed submission reported', 40000);
    // The same page advances 30 s after the submit. It must be picked up with no human Resume
    // (a Resume is what increments `attempt`), which the stopped-on-attention version could not do.
    await until(async () => await stage() === 'verification', 'late advance continues without a Resume', 25000);
    const state = await command({ type: 'state' });
    assert.equal(state.proton.attempt, attempt, 'a late advance must not require a Resume');
    assert.equal(await target.evaluate(() => localStorage.getItem('lateSubmissions')), '1');
    await command({type:'proton-cancel'});
    await target.close();
    await context.unroute(pattern, route);
  });
  await check('agents use the same controller commands through a profile-specific mailbox', async () => {
    await command({ type: 'agent-poll' });
    const state = await command({ type: 'state' });
    const request = async (path, body) => {
      const response = await fetch(`http://127.0.0.1:${pairing.port}${path}`, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${pairing.token}`, 'Content-Type':'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
      return { code: response.status, value: await response.json() };
    };
    const created = await request('/v1/browser/commands', { profileId: state.profileId, command: { type:'proton-prepare', email:'another@example.test', name:'Prepared by agent' } });
    assert.equal(created.code,202);
    await command({ type:'agent-poll' });
    const result = (await request(`/v1/browser/commands/${created.value.id}`)).value;
    assert.equal(result.status,'complete');assert.equal(result.result.value.preparedProton.name,'Prepared by agent');
    assert.equal((await request('/v1/browser/commands',{profileId:state.profileId,command:{type:'proton-start',email:'another@example.test'}})).code,400);
    assert.equal((await command({type:'state'})).proton.stage,'cancelled');
    await until(async()=>await page.locator('#proton-email').inputValue()==='another@example.test','prepared form renders');
    await page.locator('#proton-email').fill('human-edit@example.test');
    await page.getByRole('heading',{name:'Free accounts & exits'}).click();
    await page.waitForTimeout(2400);
    assert.equal(await page.locator('#proton-email').inputValue(),'human-edit@example.test');
  });
  await exerciseUi({ check, page, context, extensionId, command, until, control, pairing, coverage });
  await check('options layout fits a narrow screen', async () => {
    await page.setViewportSize({ width: 390, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.screenshot({ path: path.join(artifactDir, 'hardened-options-mobile.png'), fullPage: true });
  });
  await coverage.collect(page);
  const ui = coverage.report();
  await writeFile(path.join(artifactDir, 'ui-controls.json'), JSON.stringify(ui, null, 2));
  coverage.verify(JSON.parse(await readFile(path.join(root, 'extension', 'manifest.json'), 'utf8')));
  console.log(`${ui.exercised.length}/${ui.controls.length} UI controls and choices exercised.`);
  await writeFile(path.join(artifactDir, 'qa-results.json'), JSON.stringify({ passed: results.length, results }, null, 2));
  console.log(`${results.length} browser integration checks passed.`);
} catch (error) {
  if (page && !page.isClosed()) await page.screenshot({ path: path.join(artifactDir, 'qa-failure.png'), fullPage: true }).catch(() => {});
  throw error;
} finally {
  await incognito?.close();
  await nonTarget?.close();
  await context?.close();
  if (fixture.exitCode === null && fixture.signalCode === null) {
    if (pairing) fixture.stdin.end(JSON.stringify({ action: 'stop' }) + '\n');
    else fixture.kill();
    await Promise.race([once(fixture, 'exit'), new Promise(resolve => {
      const timer = setTimeout(() => { fixture.kill(); resolve(); }, 10000);
      timer.unref();
    })]);
  }
  await rm(profile, { recursive: true, force: true });
  await rm(controlProfile, { recursive: true, force: true });
}

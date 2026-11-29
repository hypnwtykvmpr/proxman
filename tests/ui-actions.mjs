import assert from 'node:assert/strict';

export async function exerciseUi({ check, page, context, extensionId, command, until, control, pairing, coverage }) {
  const state = () => command({ type: 'state' });
  const waitState = (predicate, label) => until(async () => predicate(await state()), label);
  const notice = text => until(async () => (await page.locator('#notice').innerText()).includes(text), text);
  const accounts = () => page.locator('#accounts .account');
  const row = name => accounts().filter({ hasText: name });

  await check('the options quick setup handles both permission outcomes and both free pools', async () => {
    // Remove the route created by the diagnosis action so this asserts a real new write.
    for (const account of (await state()).snapshot.accounts.filter(x => x.provider === 'riseup' || x.provider === 'vpngate')) {
      await row(account.name).getByRole('button', { name: 'Remove', exact: true }).click();
      await waitState(s => !s.snapshot.accounts.some(a => a.id === account.id), 'removed old free route');
    }
    await page.locator('#quick-vpn-gate').check();
    await page.locator('#quick-vpn-gate').uncheck();
    await page.locator('#quick-setup').click();
    await notice('Allow local helper access');
    assert.deepEqual(await page.evaluate(() => globalThis.fixturePermissionRequest), { permissions: ['nativeMessaging'] });
    assert.equal((await state()).snapshot.accounts.some(a => a.provider === 'riseup'), false);
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    await worker.evaluate(({ port, token }) => {
      globalThis.fixtureNative = [];
      chrome.runtime.connectNative = host => {
        const listeners = new Set(), disconnect = new Set();
        return {
          onMessage: { addListener: callback => listeners.add(callback), removeListener: callback => listeners.delete(callback) },
          onDisconnect: { addListener: callback => disconnect.add(callback), removeListener: callback => disconnect.delete(callback) },
          disconnect: () => { for (const listener of disconnect) listener(); },
          postMessage: message => {
            globalThis.fixtureNative.push({ host, type: message.type });
            setTimeout(() => {
              for (const listener of listeners) listener(message.type === 'start' ? {ok:true, port, token} : {stopped:true});
            }, 0);
          }
        };
      };
    }, { port: pairing.port, token: pairing.token });
    const manual = page.getByText('Manual helper connection', { exact: true });
    if (!await page.locator('#disconnect-helper').isVisible()) await manual.click();
    await page.locator('#disconnect-helper').click();
    await waitState(s => !s.paired, 'old manual pairing detached');
    await page.evaluate(() => { globalThis.fixtureAllowNative = true; });
    await page.locator('#quick-setup').click();
    await notice('Free routes set up');
    assert.deepEqual(await worker.evaluate(() => globalThis.fixtureNative), [{host:'com.proxman.helper',type:'start'}]);
    assert.deepEqual((await state()).snapshot.accounts.filter(a => ['riseup','vpngate'].includes(a.provider)).map(a => a.provider), ['riseup']);
    await page.locator('#quick-vpn-gate').check();
    await page.locator('#quick-setup').click();
    await waitState(s => s.snapshot.accounts.some(a => a.provider === 'vpngate'), 'optional route added');
    assert.equal((await state()).config.enabled, false);
  });

  await check('provider controls add a Riseup route, every VPN Gate choice, and managed Tor', async () => {
    await page.locator('#riseup-country').selectOption('ca');
    await page.locator('#add-riseup').click();
    await notice('Free provider route requested');
    assert.equal((await state()).snapshot.accounts.filter(a => a.provider === 'riseup' && a.country === 'ca').length, 2);
    for (const country of ['jp', 'ca', 'ro']) {
      const count = (await state()).snapshot.accounts.filter(a => a.provider === 'vpngate' && a.country === country).length;
      await page.locator('#vpngate-country').selectOption(country);
      await page.locator('#add-vpngate').click();
      await notice('Fallback route requested: VPN Gate · ' + country.toUpperCase());
      await waitState(s => s.snapshot.accounts.filter(a => a.provider === 'vpngate' && a.country === country).length === count + 1, 'saved VPN Gate country');
    }
    await page.locator('#tor-panel summary').click();
    await page.locator('#tor-country').fill('!@');
    await page.locator('#add-tor').click();
    await notice('Use a two-letter exit country');
    await page.locator('#tor-country').fill('nl');
    await page.locator('#add-tor').click();
    await waitState(s => s.snapshot.accounts.some(a => a.provider === 'tor' && a.managed && a.country === 'nl'), 'managed route persisted');
  });

  await check('manual remote proxy and local Tor account controls write the chosen settings', async () => {
    for (const [index, scheme] of ['http', 'socks5'].entries()) {
      await page.locator('#add-panel summary').click();
      await page.locator('#provider').selectOption('proxy');
      assert.equal(await page.locator('#wg-file').isVisible(), false);
      const name = `Remote fixture ${scheme}`;
      await page.locator('#account-name').fill(name);
      await page.locator('#proxy-host').fill(`proxy-${index}.example.test`);
      await page.locator('#proxy-scheme').selectOption(scheme);
      await page.locator('#account-port').fill(String(18090 + index));
      await page.locator('#account-form button[type="submit"]').click();
      await waitState(s => s.snapshot.accounts.some(a => a.name === name &&
        a.host === `proxy-${index}.example.test` && a.scheme === scheme && a.port === 18090 + index), 'saved proxy choice');
      assert.equal(await page.locator('#add-panel').evaluate(node => node.open), false);
    }
    await page.locator('#add-panel summary').click();
    await page.locator('#provider').selectOption('tor');
    assert.equal(await page.locator('#proxy-scheme').isVisible(), false);
    assert.equal(await page.locator('#account-port').inputValue(), '9050');
    await page.locator('#account-name').fill('Local Tor fixture');
    await page.locator('#account-port').fill('19055');
    await page.locator('#account-form button[type="submit"]').click();
    await waitState(s => s.snapshot.accounts.some(a => a.provider === 'tor' && !a.managed && a.port === 19055), 'saved unmanaged Tor');
  });

  await check('a payment-required provider has no settings action or worker command', async () => {
    const exposed = await page.evaluate(() => {
      const manifest = chrome.runtime.getManifest();
      return JSON.stringify([manifest.content_scripts, manifest.web_accessible_resources]);
    });
    assert.doesNotMatch(exposed, /oracle\.com/i);
    assert.equal(await page.locator('#oracle-panel').count(), 0);
    const current = await state();
    assert.equal(current.capabilities.includes('oracle-start'), false);
    assert.equal('oracle' in current, false);
    const pagesBefore = context.pages();
    const oracleHosts = /^https:\/\/(?:signup\.cloud|cloud)\.oracle\.com\//;
    await context.route(oracleHosts, route => route.abort());
    try {
      for (const type of ['oracle-start', 'oracle-provision', 'owner-profile-save', 'oci-public-key']) {
        await assert.rejects(command({type}), /Unknown command/);
      }
      assert.deepEqual(context.pages(), pagesBefore);
    } finally {
      await context.unroute(oracleHosts);
    }
  });

  await check('saved Proton credentials are revealed and then cleared by the controls', async () => {
    await page.locator('#signin-panel summary').click();
    await page.locator('#signin-refresh').click();
    const saved = page.locator('#proton-signins .rule').filter({ hasText:'Automated Proton fixture' });
    await saved.getByRole('button', {name:'Show sign-in'}).click();
    await until(async () => await page.locator('#signin-secret').isVisible(), 'explicit credential reveal');
    assert.match(await page.locator('#signin-secret').textContent(), /^Email: person@example\.test\nPassword: .{24,}$/);
    await page.locator('#signin-hide').click();
    assert.equal(await page.locator('#signin-secret').textContent(), '');
    assert.equal(await page.locator('#signin-secret').isVisible(), false);
    await page.locator('#proton-signins .rule').filter({ hasText:'Existing Proton fixture' })
      .getByRole('button', {name:'Show sign-in'}).click();
    await until(async () => (await page.locator('#signin-secret').textContent()).includes('sign in with your own password'), 'existing account has no saved password');
    await page.locator('#signin-hide').click();
  });

  await check('account testing and reordering, pinned rules, presets and retry reset persist', async () => {
    await control({ action:'fail', index:0, value:false });
    const fixtureIds = new Set(pairing.accounts.map(account => account.id));
    const bothHealthy = snapshot => snapshot?.accounts.filter(a => fixtureIds.has(a.id) && a.healthy).length === fixtureIds.size;
    await until(async () => bothHealthy((await control({action:'status'})).snapshot), 'both fixture gateways recovered');
    await page.locator('#refresh').click();
    await notice('Checks requested');
    await waitState(s => bothHealthy(s.snapshot), 'worker sees both healthy gateways');
    const second = row('Free gateway fixture 2');
    await second.getByRole('button', {name:'Test', exact:true}).click();
    await until(async () => /\bnl\b/i.test(await second.locator('.test-result').innerText()), 'tested exit displayed');
    await page.locator('#refresh').click();
    await notice('Checks requested');
    assert.match(await second.locator('.test-result').innerText(), /\bnl\b/i);
    await second.getByRole('button', {name:'Move Free gateway fixture 2 up'}).click();
    await waitState(s => s.config.accountOrder[0] === pairing.accounts[1].id, 'account priority persists');
    for (const { id } of (await state()).snapshot.accounts) {
      await page.locator('#rule-account').selectOption(id);
      await page.locator('#rule-domain').fill('pinned.test');
      await page.locator('#rule-form button[type="submit"]').click();
      await waitState(s => s.config.rules.some(r => r.domain === 'pinned.test' && r.accountId === id), 'saved explicit account');
    }
    await page.locator('#rules .rule').filter({hasText:'pinned.test'}).getByRole('button', {name:'Remove'}).click();
    await waitState(s => !s.config.rules.some(r => r.domain === 'pinned.test'), 'removed rule');
    await page.locator('#preset').click();
    await notice('Starter rules added');
    const before = (await state()).config.rules;
    assert.ok(before.some(r => r.domain === 'pornhub.com'));
    await page.locator('#preset').click();
    await until(async () => (await state()).config.rules.length === before.length, 'starter rules are idempotent');
    await page.locator('#enabled').check();
    await waitState(s => s.config.enabled, 'options turns routing on');
    await command({type:'rotate', host:'route.test'});
    await waitState(s => Object.keys(s.rotations).length > 0, 'retry state exists');
    await page.locator('#reset').click();
    await waitState(s => Object.keys(s.rotations).length === 0, 'options cleared retries');
    await page.locator('#enabled').uncheck();
    await waitState(s => !s.config.enabled, 'options turns routing off');
  });

  await check('site popup actions save a real site rule, rotate the route, and open settings', async () => {
    const siteUrl = 'http://popup.test/site';
    const intercepted = route => route.fulfill({ body:'Popup site fixture' });
    await context.route(siteUrl, intercepted);
    const site = await context.newPage();
    await site.goto(siteUrl);
    await context.unroute(siteUrl, intercepted);
    const popup = await context.newPage();
    // Chrome's toolbar popup is not exposed by headless Playwright. Keep the
    // actual extension and real site tab, and model only Chrome's active-tab answer.
    await popup.addInitScript(siteUrl => {
      const query = chrome.tabs.query.bind(chrome.tabs);
      chrome.tabs.query = async () => (await query({})).filter(tab => tab.url === siteUrl);
    }, siteUrl);
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);
    await until(async () => (await popup.locator('#site').innerText()) === 'popup.test', 'popup sees site');
    await popup.locator('#add').click();
    await waitState(s => s.config.enabled && s.config.rules.some(r => r.domain === 'popup.test' && r.accountId === 'auto'), 'popup adds site');
    const gateway = JSON.parse(await (await site.reload()).text()).gateway;
    await popup.locator('#next').click();
    await waitState(s => s.rotations['popup.test']?.excluded.length === 1, 'popup rotates account');
    await until(async () => { try { return JSON.parse(await site.locator('body').innerText()).gateway !== gateway; } catch { return false; } }, 'popup reloads site on next gateway');
    await popup.locator('#reset').click();
    await waitState(s => !s.rotations['popup.test'], 'popup cleared retries');
    await popup.locator('#enabled').uncheck();
    await waitState(s => !s.config.enabled, 'popup disables routing');
    await popup.locator('#enabled').check();
    await waitState(s => s.config.enabled, 'popup enables routing');
    await popup.locator('#enabled').uncheck();
    await waitState(s => !s.config.enabled, 'popup leaves routing off');
    // Exercise opening a new settings tab; foreground tab reporting differs
    // across headless browsers when settings is already open.
    const settingsUrl = page.url();
    await coverage.collect(page);
    await page.goto('about:blank');
    const [settings] = await Promise.all([
      context.waitForEvent('page'),
      popup.locator('#options').click(),
    ]);
    await settings.waitForURL(`chrome-extension://${extensionId}/options.html`);
    await until(async () => (await settings.locator('#connection').innerText()) === 'Helper paired', 'settings loaded from popup');
    await settings.close();
    await page.goto(settingsUrl);
    await until(async () => (await page.locator('#connection').innerText()) === 'Helper paired', 'original settings restored');
    await coverage.collect(popup);
    await popup.close();
    await site.close();
  });

  await check('helper disconnect clears pairing and every authored link navigates', async () => {
    if (!(await page.locator('#disconnect-helper').isVisible())) {
      await page.getByText('Manual helper connection', { exact: true }).click();
    }
    await page.locator('#disconnect-helper').click();
    await waitState(s => !s.paired && !s.snapshot, 'helper detached');
    assert.equal((await state()).config.enabled, false);
    await page.bringToFront();
    const protonPanel = page.locator('#proton-panel');
    if (!(await protonPanel.evaluate(panel => panel.open))) {
      await protonPanel.locator('summary').click();
    }
    const links = await page.locator('a[href^="https:"]').evaluateAll(nodes => nodes.map(n => n.href));
    assert.deepEqual(links.sort(), [
      'https://proton.me/legal/privacy',
      'https://proton.me/legal/terms',
      'https://proton.me/support/appeal-abuse',
      'https://protonvpn.com/free-vpn',
      'https://riseup.net/en/vpn',
      'https://www.torproject.org/download/'
    ]);
    for (const url of links) {
      await context.route(url, route => route.fulfill({body:'Link target fixture'}));
      const link = page.locator(`a[href="${url}"]`);
      await link.waitFor({ state: 'visible' });
      const [tab] = await Promise.all([page.waitForEvent('popup'), link.click()]);
      await tab.waitForURL(url);
      assert.equal(await tab.locator('body').innerText(), 'Link target fixture');
      await tab.close();
    }
    await coverage.collect(page);
    // Record the click prior to this full document navigation.
    await Promise.all([
      page.waitForURL(url => url.pathname === '/options.html' && url.hash === ''),
      page.locator('.brand').click(),
    ]);
    await until(async () => await page.locator('#connection').innerText() === 'Helper not paired', 'settings home loaded');
  });
}

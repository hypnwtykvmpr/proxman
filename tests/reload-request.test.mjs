// A code update reaches the running extension without a human click on chrome://extensions.
//
// Chrome reads an extension page's scripts from disk on every page load but keeps the service
// worker in memory, so the options page is the one place that can run current code in a stale
// install. `?reload-extension=1` there calls chrome.runtime.reload().
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { RELOAD_PARAM, applyReloadRequest, isReloadRequest } from '../extension/lib/reload-request.js';

const optionsSource = readFileSync(new URL('../extension/options.js', import.meta.url), 'utf8');

function harness(search, pathname = '/options.html', hash = '') {
  const calls = [];
  return {
    calls,
    run: () => applyReloadRequest({
      search, pathname, hash,
      replace: url => calls.push(['replace', url]),
      reload: () => calls.push(['reload']),
    }),
  };
}

test('the reload parameter is the documented one and nothing else triggers a reload', async () => {
  assert.equal(RELOAD_PARAM, 'reload-extension');
  for (const search of ['', '?reload-extension=0', '?reload=1', '?reload-extension', '?reload-extension=true', '?other=1']) {
    assert.equal(isReloadRequest(search), false, `${search} must not request a reload`);
    const probe = harness(search);
    assert.equal(await probe.run(), false);
    assert.deepEqual(probe.calls, [], `${search} must do nothing`);
  }
  assert.equal(isReloadRequest('?reload-extension=1'), true);
  assert.equal(isReloadRequest('?a=b&reload-extension=1'), true);
});

test('a reload request strips the parameter before reloading, exactly once', async () => {
  const probe = harness('?reload-extension=1', '/options.html', '#proton-panel');
  assert.equal(await probe.run(), true);
  assert.deepEqual(probe.calls, [['replace', '/options.html#proton-panel'], ['reload']],
    'the clean URL must be written before the reload, or a refresh loops');
  assert.equal(probe.calls.filter(([kind]) => kind === 'reload').length, 1);
});

test('a page with no history API still reloads', async () => {
  const calls = [];
  const requested = await applyReloadRequest({
    search: `?${RELOAD_PARAM}=1`, pathname: '/options.html', hash: '',
    replace: () => { throw new Error('history is not available'); },
    reload: () => calls.push('reload'),
  });
  assert.equal(requested, true);
  assert.deepEqual(calls, ['reload']);
});

test('the options page calls the hook with the live page state', async () => {
  assert.match(optionsSource, /import \{ applyReloadRequest \} from '\.\/lib\/reload-request\.js';/);
  assert.match(optionsSource, /applyReloadRequest\(\{[\s\S]*?search: location\.search[\s\S]*?reload: \(\) => chrome\.runtime\.reload\(\)/,
    'options.js must pass the real query string and reload the runtime');
  // A hook that fires without the parameter would reload the extension on every settings visit.
  assert.doesNotMatch(optionsSource, /applyReloadRequest\(\)/);
});

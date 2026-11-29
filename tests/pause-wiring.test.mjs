// Wiring guards for the shared D20 pause machine.
//
// The failure this catches is the one that actually happened: lib/pause.js existed, was fully unit
// tested, and no content script imported it — so the two provider flows drifted and the tests were
// green about a module the product never ran. The other half is the import itself: a content script
// runs in the page's origin, so `import(chrome.runtime.getURL('lib/…'))` only works when the file is
// listed in web_accessible_resources for that page's host. Without that entry the import rejects and
// the prefill silently never runs on the live page.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const extension = join(root, 'extension');
const manifest = JSON.parse(readFileSync(join(extension, 'manifest.json'), 'utf8'));
const read = name => readFileSync(join(extension, name), 'utf8');
const scripts = manifest.content_scripts;
const war = manifest.web_accessible_resources || [];

test('every content script that imports a lib module has it in web_accessible_resources', () => {
  let checked = 0;
  for (const entry of scripts) {
    for (const file of entry.js) {
      const source = read(file);
      for (const match of source.matchAll(/chrome\.runtime\.getURL\('([^']+)'\)/g)) {
        const resource = match[1];
        checked += 1;
        const allow = war.filter(item => item.resources.includes(resource));
        assert.ok(allow.length, `${file} imports ${resource}, which is not web-accessible`);
        for (const target of entry.matches) {
          assert.ok(allow.some(item => item.matches.includes(target)),
            `${resource} is not exposed to ${target}, where ${file} runs`);
        }
      }
    }
  }
  assert.ok(checked >= 2, `expected the Proton lib imports, saw ${checked}`);
});

test('the Proton content script uses the shared pause machine', () => {
  const source = read('proton-content.js');
  assert.match(source, /lib\/pause\.js/);
  assert.match(source, /nextAction\(/);
  assert.match(source, /describeScreen\(document\)/);
});

test('content scripts stay classic scripts: they parse without module syntax', () => {
  for (const entry of scripts) {
    for (const file of entry.js) {
      const source = read(file);
      assert.doesNotThrow(() => new vm.Script(source, { filename: file }),
        `${file} must parse as a classic content script`);
    }
  }
});

test('no caller depends on the removed signature field', () => {
  for (const entry of scripts) {
    for (const file of entry.js) {
      assert.doesNotMatch(read(file), /\.signature/, `${file} still reads the removed signature field`);
    }
  }
  const lib = read('lib/pause.js');
  assert.doesNotMatch(lib, /export function signature/, 'the signature API is gone; a stale export is dead code');
});

test('the Proton flow ignores only its own generated password on the create path', () => {
  const source = read('proton-content.js');
  assert.match(source, /session\.mode === 'create' \? \['password'\] : \[\]/,
    'the tool-generated password is automation; the login password is the owner\'s');
  assert.match(source, /await pauseBlocksClick\(\)/, 'clicks must be gated by the pause machine');
});

test('every page click in the Proton flow goes through the pause gate', () => {
  // The platform radio was clicked directly (`router.click()`), so a CAPTCHA or password beside that
  // form did not stop it: automation acted inside a step that belonged to the owner. One gated
  // helper is the whole invariant, and a second raw click is the way it comes back.
  const source = read('proton-content.js');
  const raw = [...source.matchAll(/^\s*\S.*\.click\(\);/gm)].map(m => m[0].trim());
  assert.equal(raw.length, 1, `expected one click helper, saw ${raw.length}: ${raw.join(' | ')}`);
  assert.match(raw[0], /clicks\.add\(e\); e\.click\(\)/, 'the only click must be the gated helper');
  assert.doesNotMatch(source, /router\.click\(\)/, 'the platform radio must not be clicked outside the gate');
  assert.match(source, /await click\(router,/, 'the router radio goes through the same gated helper');
});

test('the pause point is published to the worker, not only written to the page', () => {
  const source = read('proton-content.js');
  assert.match(source, /type: 'proton-pause'/, 'the tab must report its pause point so the UI and state can name it');
  assert.match(source, /await publishPause\(action\.point\)/, 'a pause publishes its point');
  assert.match(source, /await publishPause\(null\)/, 'solving the step clears it');
});

// The live check must find the helper's store on every platform the product claims (D1/D7).
// macOS keeps it under Application Support; a Linux container and a Windows machine do not have that
// path, so PROXMAN_STATE_DIR has to win — silently falling back would send verify-live.mjs after a
// file that is not the running helper's.
//
// Expectations are built with path.join, not with literal forward slashes: on Windows a joined path is
// backslash-separated, and a test that hardcodes `/state/data/accounts.json` fails there while the
// product is right. That is exactly what the first native Windows run of this file reported.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import { stateDirectory, stateFile } from '../scripts/live-state.mjs';

const home = '/tmp/example';
const macDefault = join(home, 'Library', 'Application Support', 'Proxman');

test('macOS keeps its Application Support default', () => {
  assert.equal(stateDirectory({}, home), macDefault);
  assert.equal(stateFile({}, home), join(macDefault, 'accounts.json'));
});

test('PROXMAN_STATE_DIR is honoured, which is what the container pass relies on', () => {
  assert.equal(stateDirectory({ PROXMAN_STATE_DIR: '/state/data' }, home), '/state/data');
  assert.equal(stateFile({ PROXMAN_STATE_DIR: '/state/data' }, home), join('/state/data', 'accounts.json'));
});

test('a blank or whitespace override is not a directory', () => {
  for (const value of ['', '   ', undefined, null]) {
    assert.equal(stateDirectory({ PROXMAN_STATE_DIR: value }, home), macDefault);
  }
});

test('a trailing separator does not produce a doubled one', () => {
  assert.equal(stateFile({ PROXMAN_STATE_DIR: '/state/data/' }, home), join('/state/data', 'accounts.json'));
});

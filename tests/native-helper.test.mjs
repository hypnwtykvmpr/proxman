// Unit boundary for the native messaging handshake: no browser, no registry, no provider.
// Port semantics mirror Chrome: a self-initiated disconnect() does not fire the caller's
// own onDisconnect listeners; the host process dying fires them exactly once.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { startNativeHelper, stopNativeHelper } from '../extension/lib/native-helper.js';

function fakePort() {
  const messageListeners = new Set(), disconnectListeners = new Set();
  return {
    posted: [], disconnectCalls: 0,
    onMessage: { addListener: f => messageListeners.add(f), removeListener: f => messageListeners.delete(f) },
    onDisconnect: { addListener: f => disconnectListeners.add(f), removeListener: f => disconnectListeners.delete(f) },
    postMessage(message) { this.posted.push(message); },
    disconnect() { this.disconnectCalls += 1; },
    messageListeners, disconnectListeners,
    fireMessage(message) { for (const fn of [...messageListeners]) fn(message); },
    fireDisconnect() { for (const fn of [...disconnectListeners]) fn(); },
  };
}

function fakeRuntime() {
  const port = fakePort();
  return { runtime: { lastError: null, connectNative: () => port }, port };
}

const VALID = { ok: true, token: 'a'.repeat(43), port: 49152 };

test('a well-formed start reply resolves and posts exactly one start command', async () => {
  const { runtime, port } = fakeRuntime();
  const promise = startNativeHelper(runtime, () => {});
  assert.deepEqual(port.posted, [{ type: 'start' }]);
  port.fireMessage(VALID);
  const session = await promise;
  assert.equal(session.token, VALID.token);
  assert.equal(session.port, VALID.port);
  assert.equal(session.connection, port);
});

for (const [name, message] of [
  ['a null reply', null],
  ['a string reply', 'not json object'],
  ['ok with a short token', { ok: true, token: 'short', port: 49152 }],
  ['ok with a token array', { ...VALID, token: [VALID.token] }],
  ['ok with a port out of range', { ok: true, token: 'a'.repeat(43), port: 80 }],
  ['ok with a fractional port', { ok: true, token: 'a'.repeat(43), port: 49152.5 }],
]) {
  test(`malformed start reply (${name}) rejects and releases the port`, async () => {
    const { runtime, port } = fakeRuntime();
    const promise = startNativeHelper(runtime, () => {});
    port.fireMessage(message);
    await assert.rejects(promise, /invalid response/i);
    assert.equal(port.disconnectCalls, 1, 'the failed session must release its port');
  });
}

test('a start-failed reply surfaces the host error and releases the port', async () => {
  const { runtime, port } = fakeRuntime();
  const promise = startNativeHelper(runtime, () => {});
  port.fireMessage({ ok: false, error: 'Run the Proxman setup launcher to install the local tunnel engine.' });
  await assert.rejects(promise, /tunnel engine/);
  assert.equal(port.disconnectCalls, 1);
});

test('a start command that cannot be posted releases the port immediately', async () => {
  const { runtime, port } = fakeRuntime();
  port.postMessage = () => { throw new Error('Port is gone'); };
  await assert.rejects(startNativeHelper(runtime, () => {}, 25));
  assert.equal(port.disconnectCalls, 1);
  assert.equal(port.messageListeners.size, 0);
});

test('property: native startup accepts only a valid token and integer loopback port', async () => {
  const validToken = fc.stringMatching(/^[A-Za-z0-9_-]{32,128}$/);
  const validPort = fc.integer({ min: 1024, max: 65535 });
  const replies = fc.oneof(
    fc.tuple(validToken, validPort).map(([token, port]) => ({ token, port, valid: true })),
    fc.tuple(validToken, validPort).map(([token, port]) => ({ token: [token], port, valid: false })),
    fc.tuple(validToken, validPort).map(([token, port]) => ({ token, port: String(port), valid: false })),
    fc.tuple(validToken, fc.oneof(fc.integer({ max: 1023 }), fc.integer({ min: 65536 })))
      .map(([token, port]) => ({ token, port, valid: false })),
  );
  await fc.assert(fc.asyncProperty(replies, async ({ token, port, valid }) => {
    const fake = fakeRuntime();
    const start = startNativeHelper(fake.runtime, () => {});
    fake.port.fireMessage({ ok: true, token, port });
    if (valid) {
      assert.deepEqual(await start, { connection: fake.port, token, port });
      assert.equal(fake.port.disconnectCalls, 0);
    } else {
      await assert.rejects(start, /invalid response/i);
      assert.equal(fake.port.disconnectCalls, 1);
    }
  }), { numRuns: 100 });
});

test('host death before any reply rejects without firing the lifecycle callback', async () => {
  // The lifecycle callback means "the STARTED helper went away". A session that never
  // started has nothing to clean up — firing it would clear a pairing that never existed.
  const { runtime, port } = fakeRuntime();
  const lifecycle = [];
  const promise = startNativeHelper(runtime, connection => lifecycle.push(connection));
  port.fireDisconnect();
  await assert.rejects(promise, /stopped|launcher/i);
  assert.deepEqual(lifecycle, [], 'no lifecycle event for a session that never started');
});

test('host death with lastError reports the launcher guidance', async () => {
  const { runtime, port } = fakeRuntime();
  runtime.lastError = { message: 'Specified native messaging host not found.' };
  const promise = startNativeHelper(runtime, () => {});
  port.fireDisconnect();
  await assert.rejects(promise, /setup launcher/i);
});

test('a timed-out start rejects, releases the port, and ignores a late reply', async () => {
  const { runtime, port } = fakeRuntime();
  const lifecycle = [];
  const promise = startNativeHelper(runtime, connection => lifecycle.push(connection), 25);
  await assert.rejects(promise, /did not start/);
  assert.equal(port.disconnectCalls, 1, 'the timed-out session must release its port');
  assert.deepEqual(lifecycle, [], 'no lifecycle event for a session that never started');
  const before = port.disconnectCalls;
  port.fireMessage(VALID);
  port.fireMessage({ ok: false, error: 'late failure' });
  assert.equal(port.disconnectCalls, before, 'stale replies must not act on the dead session');
});

test('a late disconnect after a malformed reply does not fire the lifecycle callback', async () => {
  const { runtime, port } = fakeRuntime();
  const lifecycle = [];
  const promise = startNativeHelper(runtime, connection => lifecycle.push(connection));
  port.fireMessage({ ok: false, error: 'broken' });
  await assert.rejects(promise);
  port.fireDisconnect();
  assert.deepEqual(lifecycle, [], 'the failed session must not turn into a lifecycle event');
});

test('after a successful start a later host death fires the lifecycle callback exactly once', async () => {
  const { runtime, port } = fakeRuntime();
  const lifecycle = [];
  const promise = startNativeHelper(runtime, connection => lifecycle.push(connection));
  port.fireMessage(VALID);
  const session = await promise;
  port.fireDisconnect();
  assert.deepEqual(lifecycle, [session.connection], 'the started session reports its death');
});

test('a retry after failure starts clean and stale events cannot alter the new session', async () => {
  const first = fakeRuntime();
  const firstLifecycle = [];
  const attempt = startNativeHelper(first.runtime, connection => firstLifecycle.push(connection));
  first.port.fireDisconnect();
  await assert.rejects(attempt);

  const second = fakeRuntime();
  const secondLifecycle = [];
  const retry = startNativeHelper(second.runtime, connection => secondLifecycle.push(connection));
  second.port.fireMessage(VALID);
  const session = await retry;
  assert.equal(session.token, VALID.token);

  // Stale traffic on the dead first port: a late valid reply and a late disconnect.
  first.port.fireMessage(VALID);
  first.port.fireDisconnect();
  assert.deepEqual(firstLifecycle, [], 'the first session never started, so it stays silent');
  assert.deepEqual(secondLifecycle, [], 'stale first-session events must not touch the retry');
  assert.equal(second.port.disconnectCalls, 0, 'the retry port is unaffected');
});

test('stopNativeHelper posts stop, finishes on the stopped reply and releases the port', async () => {
  const { port } = fakeRuntime();
  const promise = stopNativeHelper(port);
  assert.deepEqual(port.posted, [{ type: 'stop' }]);
  port.fireMessage({ stopped: true });
  await promise;
  assert.equal(port.disconnectCalls, 1);
});

test('stopNativeHelper still releases the port when posting throws', async () => {
  const { port } = fakeRuntime();
  port.postMessage = () => { throw new Error('port is disconnected'); };
  await stopNativeHelper(port);
});

test('stopNativeHelper finishes when the host dies without replying', async () => {
  const { port } = fakeRuntime();
  const promise = stopNativeHelper(port);
  port.fireDisconnect();
  await promise;
});

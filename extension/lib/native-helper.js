const HOST = 'com.proxman.helper';

export function startNativeHelper(runtime, onDisconnect, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const connection = runtime.connectNative(HOST);
    const launcherError = 'Run the Proxman setup launcher for this Chrome installation, then retry.';
    let running = false;
    const fail = error => {
      clearTimeout(timer);
      connection.onMessage.removeListener(started);
      connection.onDisconnect.removeListener(disconnected);
      try { connection.disconnect(); } catch { /* The native port may already be closed. */ }
      reject(new Error(error));
    };
    const timer = setTimeout(() => fail('The local helper did not start. Run the Proxman setup launcher and retry.'), timeoutMs);
    const disconnected = () => {
      clearTimeout(timer);
      connection.onMessage.removeListener(started);
      connection.onDisconnect.removeListener(disconnected);
      // Read lastError in this callback so Chrome consumes it. Use a fixed
      // message instead of displaying diagnostics that can contain local paths.
      const failed = Boolean(runtime.lastError);
      if (running) onDisconnect(connection);
      reject(new Error(failed ? launcherError : 'The local helper stopped.'));
    };
    const started = message => {
      if (message?.ok === true && typeof message.token === 'string' && /^[\w-]{32,128}$/.test(message.token) &&
          Number.isInteger(message.port) && message.port >= 1024 && message.port <= 65535) {
        clearTimeout(timer);
        connection.onMessage.removeListener(started);
        running = true;
        resolve({ connection, port: message.port, token: message.token });
      } else {
        fail(typeof message?.error === 'string' && message.error || 'The local helper returned an invalid response.');
      }
    };
    connection.onDisconnect.addListener(disconnected);
    connection.onMessage.addListener(started);
    try { connection.postMessage({ type: 'start' }); } catch { fail(launcherError); }
  });
}

export function stopNativeHelper(connection) {
  return new Promise(resolve => {
    const finish = () => {
      clearTimeout(timer);
      connection.onMessage.removeListener(reply);
      connection.onDisconnect.removeListener(finish);
      try { connection.disconnect(); } catch {}
      resolve();
    };
    const reply = message => { if (message?.stopped) finish(); };
    const timer = setTimeout(finish, 4500);
    connection.onMessage.addListener(reply);
    connection.onDisconnect.addListener(finish);
    try { connection.postMessage({ type: 'stop' }); } catch { finish(); }
  });
}

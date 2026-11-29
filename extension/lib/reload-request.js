// A code update must not need a human click on chrome://extensions.
//
// Chrome reads an *extension page's* scripts from disk every time the page is opened, but it keeps
// the service worker's script in memory until the extension is reloaded. So opening
//   chrome-extension://<id>/options.html?reload-extension=1
// runs the current options.js, which calls chrome.runtime.reload() — the worker then restarts with
// the current background.js. Verified against Chromium: after editing a file on disk, a fresh page
// picked the change up while a stop/restart of the service worker did not.
//
// The query parameter is stripped before the reload so a later refresh of this page cannot loop,
// and nothing else (a fragment, an unknown value) triggers a reload.

export const RELOAD_PARAM = 'reload-extension';

export function isReloadRequest(search) {
  if (typeof search !== 'string') return false;
  return new URLSearchParams(search).get(RELOAD_PARAM) === '1';
}

/** Returns true when a reload was requested and started. Never throws on a malformed query. */
export async function applyReloadRequest({ search, pathname, hash, replace, reload }) {
  let requested = false;
  try { requested = isReloadRequest(search); } catch { return false; }
  if (!requested) return false;
  // Remove the parameter first: if the reload is refused (a browser policy, a store build), the
  // page is left on a clean URL instead of one that would try again on every refresh.
  try { replace(`${pathname || '/options.html'}${hash || ''}`); } catch { /* history may be unavailable; the reload still matters */ }
  reload();
  return true;
}

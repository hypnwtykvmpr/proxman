// Observe the extension's real controls, including dynamically rendered rows,
// and the DOM events driven by Playwright. Worker commands cannot count as UI actions.
import assert from 'node:assert/strict';

function observeControls() {
  if (location.protocol !== 'chrome-extension:') return;
  const surface = location.pathname.split('/').at(-1);
  const selector = 'button,input:not([type="hidden"]),select,textarea,a[href],summary,[role="button"],[role="link"],[role="switch"],[role="checkbox"],[role="tab"],[contenteditable="true"],[tabindex]:not([tabindex="-1"])';
  const controls = new Set();
  const storageKey = 'proxman-fixture-ui-events';
  const used = new Set(JSON.parse(sessionStorage.getItem(storageKey) || '[]'));
  const text = el => el.textContent.trim().replace(/\s+/g, ' ');
  function key(el) {
    const prefix = surface + ':';
    if (el.id) return prefix + '#' + el.id;
    if (el.matches('a')) return prefix + 'link ' + el.getAttribute('href');
    if (el.matches('summary')) return prefix + 'summary ' + text(el);
    if (el.form?.id && el.type === 'submit') return prefix + '#' + el.form.id + ' submit';
    const container = el.closest('#accounts, #rules, #proton-signins');
    return prefix + (container ? '#' + container.id + ' ' : '') + (text(el) || el.getAttribute('aria-label') || el.tagName);
  }
  function scan() {
    // The parser can insert an element before its label. Inventory the complete
    // initial document, then watch dynamic rows for the lifetime of the page.
    if (document.readyState === 'loading') return;
    for (const el of document.querySelectorAll(selector)) {
      const id = key(el);
      controls.add(id);
      if (el.matches('select')) for (const option of el.options) {
        if (option.disabled) continue;
        // The account selector has generated IDs. Require a click for automatic
        // routing and for a concrete account, independent of fixture identity.
        const value = el.id === 'rule-account' && option.value !== 'auto' ? '<account>' : option.value;
        controls.add(id + '=' + value);
      }
      if (el.matches('input[type="checkbox"]')) for (const value of [true, false]) controls.add(id + '=' + value);
    }
  }
  for (const type of ['click', 'input', 'change']) document.addEventListener(type, event => {
    const el = event.target instanceof Element && event.target.closest(selector);
    if (!el || el.matches(':disabled')) return;
    const id = key(el);
    if (el.matches('select,input[type="checkbox"]')) {
      if (type !== 'change') return;
      const value = el.type === 'checkbox' ? el.checked : el.id === 'rule-account' && el.value !== 'auto' ? '<account>' : el.value;
      used.add(id + '=' + value);
    } else if (el.matches('textarea,input:not([type="button"]):not([type="submit"])') && type === 'click') {
      return;
    }
    used.add(id);
    sessionStorage.setItem(storageKey, JSON.stringify([...used]));
  }, true);
  document.addEventListener('DOMContentLoaded', scan, { once: true });
  new MutationObserver(scan).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['id','href','role','type'] });
  globalThis.proxmanUiCoverage = () => {
    scan();
    return { controls: [...controls], used: [...used] };
  };
}

export function observeUi(context) {
  return context.addInitScript(observeControls);
}

export function uiCoverage() {
  const controls = new Set();
  const used = new Set();
  return {
    async clickInjected(page, host, name, verifyEffect) {
      const cdp = await page.context().newCDPSession(page);
      try {
        const { root } = await cdp.send('DOM.getDocument');
        const { nodeId } = await cdp.send('DOM.querySelector', { nodeId: root.nodeId, selector: host });
        const { node } = await cdp.send('DOM.describeNode', { nodeId, depth: -1, pierce: true });
        const interactive = [];
        function label(element) {
          return element.nodeValue || (element.children || []).map(label).join('');
        }
        function walk(element) {
          const attribute = key => {
            const children = element.attributes || [];
            const index = children.indexOf(key);
            return index >= 0 ? children[index + 1] : '';
          };
          if (['button','input','select','textarea','a','summary'].includes(element.localName) ||
              ['button','switch','checkbox','tab'].includes(attribute('role'))) {
            const title = attribute('aria-label') || label(element).trim() || attribute('id') || element.localName;
            const id = host + ': ' + title;
            controls.add(id);
            interactive.push({ id, title, backendNodeId: element.backendNodeId });
          }
          for (const child of [...(element.children || []), ...(element.shadowRoots || [])]) walk(child);
        }
        walk(node);
        const target = interactive.find(item => item.title === name);
        assert.ok(target, `No injected control named ${name}`);
        const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: target.backendNodeId });
        const box = model.content;
        await page.mouse.click((box[0] + box[4]) / 2, (box[1] + box[5]) / 2);
        await verifyEffect();
        used.add(target.id);
      } finally {
        await cdp.detach();
      }
    },
    async collect(...pages) {
      for (const page of pages) {
        const result = await page.evaluate(() => globalThis.proxmanUiCoverage?.());
        if (!result) continue;
        for (const control of result.controls) controls.add(control);
        for (const control of result.used) used.add(control);
      }
    },
    report() {
      return { controls: [...controls].sort(), exercised: [...controls].filter(control => used.has(control)).sort() };
    },
    verify(manifest) {
      const surfaces = [
        manifest.options_page, manifest.options_ui?.page, manifest.action?.default_popup,
        manifest.side_panel?.default_path, manifest.devtools_page, ...Object.values(manifest.chrome_url_overrides || {})
      ].filter(Boolean);
      for (const file of surfaces) {
        assert.ok([...controls].some(x => x.startsWith(file + ':')), `No browser interactions observed for ${file}`);
      }
      assert.deepEqual([...controls].filter(id => !used.has(id)).sort(), [], 'Controls missing a browser interaction');
    }
  };
}

// Runs in Chrome's isolated world; never exposes passwords or keys to page messages.
(() => {
  if (window.top !== window || chrome.extension?.inIncognitoContext) return;
  const send = async message => {
    const response = await chrome.runtime.sendMessage(message);
    if (!response?.ok) throw new Error(response?.error || 'Setup is unavailable.');
    return response.value;
  };
  const visible = e => e && !e.hidden && e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0 && getComputedStyle(e).visibility !== 'hidden';
  const elements = (selector, root = document) => [...root.querySelectorAll(selector)].filter(visible);
  const exactButton = (label, root = document) => elements('button, input[type="submit"]', root).find(e => !e.disabled && (e.textContent.trim() || e.value) === label);
  const fill = (e, value) => {
    if (!e || e.value === value) return;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, value);
    e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true }));
  };
  let banner, status, credentials, session, busy = false, stopped = false, clicks = new WeakSet(), lastStage, lastDetail = '', lastReport = null, retry = null, unknownSince = 0, submitAt = 0, stallReported = false, decisionSent = false, dismissalAt = 0;
  let routing;
  // How long a human-submitted signup may sit unchanged before the setup says nothing moved.
  // The clock starts on the human's own submit, never when the form is first seen: a filled form
  // nobody has submitted is simply waiting for the human, not a refusal.
  const SIGNUP_STALL_MS = 20000;
  const SIGNUP_SUBMIT = 'Start using Proton VPN';
  // Only a trusted gesture on the signup button (or its form) arms the clock, so the script's own
  // fills, focus events and any synthetic click can never look like a submission.
  function armSubmit(event) {
    if (!event.isTrusted || submitAt) return;
    if (!/\/signup/.test(location.pathname)) return;
    const button = event.type === 'submit' ? null : event.target?.closest?.('button, input[type="submit"]');
    if (event.type === 'submit' || (button && (button.textContent.trim() || button.value) === SIGNUP_SUBMIT)) submitAt = Date.now();
  }
  document.addEventListener('click', armSubmit, true);
  document.addEventListener('submit', armSubmit, true);
  function show(text) {
    if (!document.documentElement) return;
    if (!banner) {
      banner = document.createElement('div'); banner.id = 'proxman-setup-status';
      const shadow = banner.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = ':host{all:initial;position:fixed;bottom:18px;right:18px;z-index:2147483647;color-scheme:dark}section{font:14px/1.5 system-ui;background:#141e28;color:#edf4f5;border:1px solid #3c515f;border-radius:14px;box-shadow:0 10px 50px #0008;padding:16px;max-width:330px}strong{color:#62d6c3}p{margin:6px 0 12px}button{background:#1a2733;color:#edf4f5;border:1px solid #3c515f;border-radius:7px;padding:6px 12px;cursor:pointer}';
      const box = document.createElement('section'), title = document.createElement('strong'); title.textContent = 'Proxman · authorized setup';
      status = document.createElement('p'); status.setAttribute('role', 'status');
      const cancel = document.createElement('button'); cancel.textContent = 'Stop automation';
      cancel.addEventListener('click', async () => { stopped = true; credentials = null; await send({ type: 'proton-progress', stage: 'attention' }).catch(() => {}); show('Automation stopped. Resume or cancel from Proxman settings.'); });
      box.append(title, status, cancel); shadow.append(style, box); document.documentElement.append(banner);
    }
    status.textContent = text;
  }
  async function progress(stage, text, detail) {
    show(text);
    // A detail is re-sent only when it changes, so the worker is not woken every second.
    const encoded = detail ? JSON.stringify(detail) : '';
    if (detail) lastReport = detail;
    if (stage !== lastStage || encoded !== lastDetail) {
      await send({ type: 'proton-progress', stage, ...(detail ? { detail } : {}) });
      lastStage = stage; lastDetail = encoded;
    }
  }
  async function click(e, stage, text) {
    if (!e || clicks.has(e)) return false;
    if (await pauseBlocksClick()) return false;
    // Recheck authorization immediately before each DOM mutation with side effects.
    await send({ type: 'proton-check' });
    await progress(stage, text); clicks.add(e); e.click(); unknownSince = 0; return true;
  }
  async function step() {
    const current = await send({ type: 'proton-check' });
    if (current.attempt !== session.attempt) { session = current; clicks = new WeakSet(); unknownSince = 0; submitAt = 0; stallReported = false; decisionSent = false; dismissalAt = 0; }
    // The payment gate outranks every other reading of the page, including human prompts and
    // validation errors: those are recoverable waits, and a genuine payment surface makes the
    // attempt terminal no matter what else is showing beside it. Never select, submit, or pay
    // for a premium plan or trial. A real payment control — card inputs, a payment-method
    // picker, or an embedded checkout frame — is either optional paid-plan advertising, closed
    // once through a benign control in the SAME container, or a required-payment gate, which
    // ends this attempt for good. Text-only upsells and bare PayPal marketing never reach here:
    // without a real checkout control there is nothing to close. When the container cannot be
    // determined the surface cannot be distinguished reliably, and the attempt ends rather
    // than guessing.
    const paymentInputs = elements('input[autocomplete="cc-number"], input[autocomplete="cc-exp"], input[autocomplete="cc-csc"], iframe[title*="payment"], iframe[src*="paypal.com"], input[name*="cardnumber" i], input[id*="card-number" i], input[name*="cvc" i], select[name*="payment" i], input[type="radio"][name*="payment" i]');
    if (paymentInputs.length) {
      const offer = paymentInputs[0].closest?.('dialog, [role="dialog"], [class*="modal" i], [class*="dialog" i]')
        || paymentInputs[0].closest?.('form') || null;
      // Candidates live inside the offer container only: a Skip or Close elsewhere on the page
      // belongs to unrelated UI and must never be clicked on the payment form's behalf. Only a
      // native type=button control qualifies — links and role=button elements can navigate, and
      // a submit-capable button could post the card form.
      const candidates = !offer ? [] : elements('button', offer)
        .filter(e => !e.disabled && e.type === 'button')
        .map(e => ({ e, label: ((e.textContent?.trim() || e.value || '').trim() || String(e.getAttribute?.('aria-label') || '').trim()).toLowerCase() }))
        .filter(c => c.label);
      const verdict = pauseLib ? pauseLib.paymentGate({ cardVisible: true, dismissLabels: candidates.map(c => c.label), dismissalAt }) : { action: 'gate' };
      if (verdict.action === 'dismiss') {
        const target = candidates.find(c => c.label === verdict.label)?.e;
        if (target && await click(target, 'waiting', 'Closing an optional paid-plan offer. Free setup continues.')) { dismissalAt = Date.now(); return; }
      }
      if (verdict.action === 'wait') {
        await progress('waiting', 'Free setup continues once the optional paid-plan offer closes.');
        return;
      }
      await progress('payment-required', 'Proton requires payment details to continue this setup. Proxman never enters a card or pays, so this attempt is stopped. Start a fresh setup if the free plan is offered again.');
      credentials = null;
      stopped = true;
      return;
    }
    // Human-required prompts take precedence over any automateable underlying form.
    const human = elements('iframe[src*="captcha"], input[autocomplete="one-time-code"], input#twoFa, input#code, input[name="code"], input[type="tel"]');
    const dialogs = elements('[role="dialog"], h1, h2, h3');
    const verification = dialogs.some(e => /(?:human verification|verify (?:your |that you|you are)|verification code|two-factor authentication|security key)/i.test(e.textContent));
    if (human.length || verification) {
      await progress('verification', 'Complete Proton’s CAPTCHA, email/SMS verification, or two-factor prompt here. Automation resumes when it clears.');
      return;
    }
    const errors = elements('[role="alert"], .field-two-error').filter(e => /error|invalid|already|failed|try again|not available|cannot|unable/i.test(e.textContent));
    if (errors.length) {
      // Not terminal (D20): the owner edits the field, the error clears, and this same loop carries on.
      // Progress stays 'waiting' because 'attention' makes the worker refuse every later stage update.
      await progress('waiting', 'Proton reported a validation or account error. Fix it on this page; automation continues on its own, nothing is clicked while the error is showing.');
      return;
    }
    const configName = `proxman-${session.id.slice(0,12)}`;
    const modalConfig = elements(':is(dialog, [role="dialog"]) textarea').find(e => {
      const lines = e.value.split(/\r?\n/).map(line => line.trim());
      return lines.includes('[Interface]') && lines.includes('[Peer]') && lines.includes(`# Key for ${configName}`);
    });
    if (modalConfig) {
      show('Importing the generated WireGuard profile into the local helper…');
      await send({ type: 'proton-import', wireguard: modalConfig.value });
      credentials = null; stopped = true; show('WireGuard profile imported. Proxman is checking its connection. Browser routing keeps your chosen setting.'); return;
    }
    const device = document.getElementById('certificate-device-name');
    if (visible(device)) {
      const form = device.closest('form');
      if (!form) return;
      fill(device, configName);
      // Router means a generic userspace WireGuard client on every supported OS.
      const router = form.querySelector('#wg-platform-Router');
      // The platform radio is a page mutation like any other: gate it, so a human check beside the
      // form stops even this click instead of automation clicking under the step it belongs to.
      if (router && !router.checked) { await click(router, 'generating', 'Selecting the generic WireGuard client profile…'); return; }
      const create = exactButton('Create', form);
      const recommendation = create?.parentElement?.previousElementSibling?.textContent || '';
      routing ||= await import(chrome.runtime.getURL('lib/routing.js'));
      const recommendedName = recommendation.match(/\b[A-Z]{2}-FREE[#-]\d+\b/i)?.[0] || '';
      if (create && routing.eligibleProtonFreeServer(recommendedName)) {
        await click(create, 'generating', 'Generating a WireGuard profile for the recommended free server…');
        return;
      }
      // The recommendation can be an exit that the router rules exclude. Only a
      // named free server in the provider's table, with its own Create button,
      // is an alternative. Never use an upgrade link or an unrelated button.
      for (const row of elements('tr', form)) {
        const name = row.cells[0]?.textContent.trim();
        const alternative = exactButton('Create', row);
        if (alternative && routing.eligibleProtonFreeServer(name)) {
          await click(alternative, 'generating', 'Generating a WireGuard profile for an eligible free server…');
          return;
        }
      }
      if (create) { await progress('attention', 'Proton has not shown a free server in a supported exit country. Choose a free server in the list, then Resume.'); credentials = null; stopped = true; return; }
      await progress('generating', 'Waiting for Proton to load an available free WireGuard server…'); return;
    }
    const pathname = location.pathname;
    const isLogin = /(?:^|\/)login(?:\/|$)/.test(pathname);
    if (isLogin || (session.mode === 'existing' && elements('input[type="password"]').length)) {
      // D20: the email and the "Sign in" press are automation's job. The password field and any
      // CAPTCHA are the owner's; the pause machine above already holds the flow on those, so this
      // branch only runs when the login page is asking for an identity we can supply.
      const passwordField = elements('input[type="password"]').length > 0;
      if (!passwordField) {
        const emailField = document.querySelector('input#username, input[name="username"], input[type="email"], input#email');
        const next = exactButton('Sign in') || exactButton('Next') || exactButton('Continue');
        // Published so a staged run is readable from `state`: an empty form that never rendered,
        // and a Continue that was pressed without the page moving, used to look identical.
        const detail = {
          path: location.pathname,
          emailField: Boolean(emailField && visible(emailField)),
          passwordField,
          submit: Boolean(next),
          clicked: false,
          buttons: elements('button, input[type="submit"]').map(e => (e.textContent.trim() || e.value || '').slice(0, 32)).filter(Boolean).slice(0, 6),
        };
        if (emailField && session.email) {
          fill(emailField, session.email);
          if (next && await click(next, 'login', 'Signing in with the saved address; the password step is yours.')) {
            detail.clicked = true;
            await progress('login', 'Signing in with the saved address; the password step is yours.', detail);
            return;
          }
        }
        await progress('login', 'Sign in with your existing Proton account. Only the password and any human check are yours; everything after continues automatically.', detail);
        return;
      }
      await progress('login', 'Sign in with your existing Proton account. Only the password and any human check are yours; everything after continues automatically.');
      return;
    }
    if (session.mode === 'create') {
      const own = exactButton('Choose my own password');
      if (own) { await click(own, 'password', 'Setting the generated password already saved privately in the local helper…'); return; }
      const pass = document.getElementById('password'), repeat = document.getElementById('password-repeat') || document.getElementById('password-confirm');
      if (visible(pass) && visible(repeat)) {
        fill(pass, credentials.password); fill(repeat, credentials.password);
        const set = exactButton('Set new password') || exactButton('Create account');
        if (await click(set, 'password', 'Applying the saved password…')) return;
      }
      const email = document.getElementById('email');
      const signup = exactButton('Start using Proton VPN');
      if (visible(email) && signup && /signup/.test(pathname)) {
        // Exact known free-plan summary, not arbitrary similarly named controls.
        if (!/Your Proton Free plan/i.test(document.body?.innerText || '')) {
          await progress('attention', 'The signup screen does not confirm a Proton Free plan. Setup stopped before submission.'); credentials = null; stopped = true; return;
        }
        // D18/D10: the form is filled for the human, who presses submit and solves the CAPTCHA.
        // Proton's terms forbid automated account creation, so this script never fires the submit
        // itself; it resumes its own automation on the pages that follow.
        // Only the email the owner chose for this setup is pre-filled. Nothing else is the
        // extension's to write: personal details belong to the owner, typed by the owner.
        let filled = 0;
        if (session.email && !email.value) { fill(email, session.email); filled = 1; }
        // One stage per tick, so the options page never flaps between "signup" and "unconfirmed".
        const stalled = submitAt && Date.now() - submitAt > SIGNUP_STALL_MS;
        if (stalled) {
          const text = 'The signup page has not advanced since you submitted it. Proton may have refused the signup; check this tab. Automation keeps watching, so if the page does advance it continues without Resume.';
          if (stallReported) show(text); else { stallReported = true; await progress('unconfirmed', text); }
        } else {
          await progress('signup', filled
            ? 'Filled the signup form from your saved details. Press “Start using Proton VPN” and complete any CAPTCHA. Proxman never submits a signup. Setup continues once the page advances.'
            : 'Press “Start using Proton VPN” and complete any CAPTCHA. Proxman never submits a signup. Setup continues once the page advances.');
        }
        return;
      }
    }
    const downloadLink = elements('a[href]').find(e => e.textContent.trim() === 'Downloads' && /\/downloads\/?$/.test(new URL(e.href).pathname) && ['https://account.protonvpn.com','https://account.proton.me'].includes(new URL(e.href).origin));
    if (downloadLink && !/\/downloads\/?$/.test(pathname)) { await click(downloadLink, 'generating', 'Opening Proton’s WireGuard generator…'); return; }
    // Downloads may render the WireGuard generator in a collapsed section.
    const wireguardSummary = elements('summary, button').find(e => /^(?:WireGuard configuration|WireGuard configuration files)$/.test(e.textContent.trim()));
    if (wireguardSummary && !clicks.has(wireguardSummary)) { await click(wireguardSummary, 'generating', 'Opening the WireGuard configuration section…'); return; }
    if (!unknownSince) unknownSince = Date.now();
    if (Date.now() - unknownSince < 15000) { await progress('waiting', 'Waiting for Proton to finish loading the next setup step…'); return; }
    if (!decisionSent) {
      decisionSent = true;
      const decision = await send({ type: 'proton-decide', features: { unknown: true, email: elements('#email').length > 0, password: elements('input[type="password"]').length > 0 } }).catch(() => null);
      const choice = decision?.available ? decision.choice : 'inspect_layout';
      const confidence = Math.round((decision?.confidence || 0) * 100);
      if (choice === 'wait_for_human') {
        // Not terminal (D20): nothing is clicked and the loop keeps polling, so finishing the step in
        // the tab resumes the setup with no Resume press. 'waiting', not 'attention', for that reason.
        await progress('waiting', `Complete the prompt in this tab to continue (${confidence}% confidence). Setup resumes automatically when the prompt clears.`);
        return;
      }
      await progress('waiting', choice === 'inspect_layout'
        ? `This Proton layout needs inspection (${confidence}% confidence); nothing was clicked and automation continues only if a recognized step appears.`
        : `Decision Service chose ${choice} (${confidence}% confidence); waiting for a recognized step. Nothing outside the authorized setup is clicked.`);
    }
  }
  async function tick() {
    if (busy || stopped) return;
    busy = true;
    try {
      // The pause machine never stops the loop: it only refuses to click through a human-only step,
      // so the flow continues by itself the moment that step is done (D20).
      await pauseNote();
      await step();
    } catch (error) {
      credentials = null;
      // D20 says the flow resumes by itself, so one transient failure (a tab URL change
      // mid-navigation, a suspended worker) must not end the setup for good. Record why in state,
      // then make ONE automatic re-connect attempt; if authorization is really gone, connect()
      // refuses quietly instead of looping.
      const reason = String((error && error.message) || error || 'unknown error').slice(0, 120);
      await send({ type: 'proton-progress', stage: lastStage || 'login', detail: { ...(lastReport || {}), error: reason } })
        .then(value => { if (value?.detail) lastReport = value.detail; })
        .catch(() => {});
      stopped = true;
      show('Setup paused or authorization ended. Open Proxman to inspect, resume, or cancel.');
      retry ||= setTimeout(() => { retry = null; stopped = false; connect(); }, 3000);
    }
    finally { busy = false; }
  }
  let timer, pauseLib = null, pausedAt = null, pauseLoaded = false, publishedPause = null;
  // Publishing the pause point is what makes D20 auditable away from this tab: the options page and
  // an agent's `state` command can say *what* the setup is waiting for, instead of guessing from the
  // stage. Allowlisted by the worker, deduplicated here so the page does not chatter.
  async function publishPause(point) {
    if (point === publishedPause) return;
    publishedPause = point;
    await send({ type: 'proton-pause', point }).catch(() => {});
  }
  const pauseOptions = () => ({ ignore: session && session.mode === 'create' ? ['password'] : [] });
  // D20: the flow pauses only at what a human must do, and resumes itself when the page moves on.
  // The state lives here so a password typed in this tab continues the setup without a Resume click.
  async function pauseGate() {
    if (!pauseLoaded) {
      pauseLoaded = true;
      try { pauseLib = await import(chrome.runtime.getURL('lib/pause.js')); } catch { pauseLib = null; }
    }
    if (!pauseLib) return null;
    const action = pauseLib.nextAction({ paused: pausedAt }, pauseLib.describeScreen(document), pauseOptions());
    if (action.action === 'pause') {
      pausedAt = { point: action.point };
      await publishPause(action.point);
      return action;
    }
    pausedAt = null;
    await publishPause(null);
    return null;
  }
  // A visible human step updates the banner without blocking the fills the automation still owns.
  // The stage is deliberately left alone: step() owns it, and two writers per tick make the options
  // page flap between "password" and "login". The point is published for the owner and for tests.
  async function pauseNote() {
    const action = await pauseGate();
    if (!action) { delete document.documentElement.dataset.proxmanPause; return; }
    document.documentElement.dataset.proxmanPause = action.point;
    show(`${action.reason} Proxman continues by itself once that is done.`);
  }
  // Nothing is clicked while a control only the owner may use is on screen; a resume needs no click.
  async function pauseBlocksClick() {
    const action = await pauseGate();
    if (!action) return false;
    show(`${action.reason} Proxman continues by itself once that is done.`);
    return true;
  }
  async function connect() {
    try {
      const value = await send({ type: 'proton-connect' });
      session = value; credentials = { password: value.password }; delete session.password;
      stopped = false; clicks = new WeakSet(); lastStage = null; unknownSince = 0; submitAt = 0; stallReported = false; decisionSent = false; publishedPause = null; dismissalAt = 0;
      show('Starting authorized Proton setup…');
      timer ||= setInterval(tick, 1000); tick();
    } catch {} // Ordinary Proton tabs remain completely untouched.
  }
  chrome.runtime.onMessage.addListener(message => {
    // This preserves an in-progress verification challenge; never reload its page.
    if (message.type === 'proton-resumed') connect();
  });
  window.addEventListener('pagehide', () => { clearInterval(timer); credentials = null; });
  connect();
})();

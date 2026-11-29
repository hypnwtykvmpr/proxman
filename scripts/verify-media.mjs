// Live destination-level media check through a real tunnel.
//
// Answers the question `docs/validation.md` left open: does a routed page's video
// actually play, or do the HTML and CDN assets merely load?  Evidence collected:
// metadata (duration, dimensions), presented video frames via
// requestVideoFrameCallback, currentTime advancing while playing, buffered ranges,
// and a ranged byte fetch of the media resource from inside the page context so the
// bytes demonstrably cross the tunnel.
//
// Opt-in like scripts/verify-live.mjs: it needs a running helper with at least one
// healthy tunnel.  Not part of `npm test`.
//
//   node scripts/verify-media.mjs [--site URL] [--json PATH]
//
// It always uses a throwaway Playwright profile under the system temp dir: the check must
// not borrow the owner's cookies or extensions.
//
// Prints a `RESULT` line for media transport and a `CONTENT` line for the destination's own
// long-form player: `proven`, `stalled`, or `absent` (the page never mounted it inside
// PROXMAN_MEDIA_CONTENT_MS, default 90000). A failed run also prints its cause as `stall=...`.
// Exit code 0 only when playback is proven (frames presented + currentTime advanced).

import { chromium } from 'playwright';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stateFile } from './live-state.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const STATE = stateFile();
const PORT = Number(process.env.PROXMAN_HELPER_PORT || 8765);
const SITE = argValue('--site') || 'https://test-videos.co.uk/vids/bigbuckbunny/mp4/h264/720/Big_Buck_Bunny_720_10s_1MB.mp4';
const JSON_OUT = argValue('--json');
const PLAY_MS = Number(process.env.PROXMAN_MEDIA_PLAY_MS || 12000);
const SITE_HOST = new URL(SITE).hostname;
// A direct media URL is rendered by Chrome's own player: no consent wall, no ad
// pre-roll and no MSE, so the measurement is deterministic and repeatable.
const DIRECT_MEDIA = /\.(mp4|m4v|webm)(\?|$)/i.test(new URL(SITE).pathname);

// Domains routed for the check: the destination itself plus the CDN hosts that
// actually serve its bytes. A media host outside this set loads direct and cannot
// be used as tunnel evidence.
const ROUTED = [...new Set([
  SITE_HOST,
  'www.cloudflare.com',
  'pornhub.com', 'www.pornhub.com', 'pornhub.org', 'pornhubpremium.com',
  'phncdn.com', 'ev.phncdn.com', 'pornhub.com.edgesuite.net',
  'xhamster.com', 'xvideos.com', 'xnxx.com'
])];

function isRoutedHost(host) {
  if (!host) return false;
  const value = String(host).toLowerCase();
  return value === SITE_HOST.toLowerCase()
    || value === 'phncdn.com' || value.endsWith('.phncdn.com')
    || ROUTED.some(domain => value === domain.toLowerCase() || value.endsWith(`.${domain.toLowerCase()}`));
}

function argValue(flag) {
  const index = process.argv.indexOf(flag);
  return index === -1 ? undefined : process.argv[index + 1];
}

const sleep = ms => new Promise(done => setTimeout(done, ms));
const token = JSON.parse(readFileSync(STATE, 'utf8')).token;

let context, profileDir, page;
const report = { site: SITE, startedAt: new Date().toISOString(), steps: [], media: {}, playback: {}, errors: [] };

function step(name, detail = {}) {
  report.steps.push({ name, at: new Date().toISOString(), ...detail });
  const details = Object.entries(detail).map(([key, value]) => `${key}=${value}`).join(' ');
  console.log(`[step] ${name}${details ? ` ${details}` : ''}`);
}

async function send(message) {
  const response = await page.evaluate(value => chrome.runtime.sendMessage(value), message);
  if (!response?.ok) throw new Error(response?.error || 'extension worker unavailable');
  return response.value;
}

try {
  profileDir = await mkdtemp(join(tmpdir(), 'proxman-media-'));
  context = await chromium.launchPersistentContext(profileDir, {
    channel: 'chromium',
    viewport: { width: 1280, height: 900 },
    args: [`--disable-extensions-except=${join(ROOT, 'extension')}`, `--load-extension=${join(ROOT, 'extension')}`]
  });

  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const extensionId = new URL(worker.url()).hostname;
  page = await context.newPage();
  page.setDefaultTimeout(45000);
  await page.goto(`chrome-extension://${extensionId}/options.html`);
  await page.waitForFunction(() => Boolean(globalThis.chrome?.runtime?.id));

  const paired = await page.evaluate(({ token, port }) => chrome.runtime.sendMessage({ type: 'pair', token, port }), { token, port: PORT });
  if (!paired?.ok) throw new Error(`pairing failed: ${paired?.error}`);
  const state = await send({ type: 'state' });
  const kept = state.config.rules.filter(rule => !ROUTED.includes(rule.domain));
  const rules = [...kept, ...ROUTED.map(domain => ({ domain, accountId: 'auto' }))];
  const saved = await send({
    type: 'save',
    revision: state.revision,
    config: { ...state.config, enabled: true, mode: 'sites', fallback: 'block', rules }
  });
  if (saved.control !== 'controlled_by_this_extension') throw new Error(`proxy control: ${saved.control}`);
  step('routing', { control: saved.control, rules: saved.config.rules.length });

  // Media and CDN response bookkeeping, plus the exit IP the tunnel presents.
  const mediaResponses = [];
  const mediaUrls = [];
  const seen = new Set();
  page.on('response', async response => {
    let url;
    try { url = new URL(response.url()); } catch { return; }
    if (!isRoutedHost(url.hostname)) return;
    const type = response.request().resourceType();
    if (!['media', 'xhr', 'fetch', 'other'].includes(type) && !/\.(mp4|m4s|webm|ts)$/i.test(url.pathname)) return;
    if (seen.has(response.url())) return;
    seen.add(response.url());
    const headers = await response.allHeaders().catch(() => ({}));
    const entry = {
      url: response.url(),
      host: url.hostname,
      status: response.status(),
      resourceType: type,
      contentType: headers['content-type'] || '',
      contentLength: headers['content-length'] || '',
      contentRange: headers['content-range'] || ''
    };
    mediaResponses.push(entry);
    if (type === 'media' || /\.(mp4|m4s|webm|ts)$/i.test(url.pathname)) mediaUrls.push(response.url());
  });

  // Attribution bookkeeping: when a destination's own player stalls, the report has to say
  // whether a request through the route failed (our problem) or the page never asked for the
  // segments at all (the site's problem). "Intermittent" is not a finding; this is.
  const failedRequests = [];
  const consoleErrors = [];
  const noteFailure = entry => { if (failedRequests.length < 40) failedRequests.push(entry); };
  page.on('requestfailed', request => {
    let host;
    try { host = new URL(request.url()).hostname; } catch { return; }
    noteFailure({
      host,
      routed: isRoutedHost(host),
      type: request.resourceType(),
      error: String(request.failure()?.errorText || '').slice(0, 80),
      path: (() => { try { return new URL(request.url()).pathname.slice(-60); } catch { return ''; } })()
    });
  });
  page.on('response', response => {
    if (response.status() < 400) return;
    let url;
    try { url = new URL(response.url()); } catch { return; }
    if (!isRoutedHost(url.hostname)) return;
    noteFailure({ host: url.hostname, routed: true, type: response.request().resourceType(), error: `HTTP ${response.status()}`, path: url.pathname.slice(-60) });
  });
  page.on('pageerror', error => {
    if (consoleErrors.length < 20) consoleErrors.push(`pageerror: ${String(error.message).slice(0, 140)}`);
  });
  page.on('console', message => {
    if (message.type() !== 'error' || consoleErrors.length >= 20) return;
    consoleErrors.push(`console: ${message.text().slice(0, 140)}`);
  });

  // MediaSource instrumentation. A stalled long-form player reports readyState 0 with no
  // explanation; counting SourceBuffer appends and their bytes, and recording any append
  // exception, separates "no segments ever arrived" from "segments arrived and did not decode".
  await page.addInitScript(() => {
    const tracker = { created: 0, appends: 0, bytes: 0, errors: [], mimes: [] };
    window.__proxmanMediaTracker = tracker;
    const source = window.MediaSource;
    if (!source) return;
    const add = source.prototype.addSourceBuffer;
    source.prototype.addSourceBuffer = function (mime) {
      const buffer = add.call(this, mime);
      tracker.created += 1;
      if (tracker.mimes.length < 6) tracker.mimes.push(String(mime).slice(0, 60));
      const append = buffer.appendBuffer;
      buffer.appendBuffer = function (data) {
        const size = (data && (data.byteLength ?? data.length)) || 0;
        try {
          const result = append.call(buffer, data);
          tracker.appends += 1;
          tracker.bytes += size;
          return result;
        } catch (error) {
          if (tracker.errors.length < 10) tracker.errors.push(`${error.name}: ${String(error.message).slice(0, 100)}`);
          throw error;
        }
      };
      buffer.addEventListener('error', () => {
        if (tracker.errors.length < 10) tracker.errors.push('SourceBuffer error event');
      });
      return buffer;
    };
  });

  let navigation = 'ok';
  try {
    await page.goto(SITE, { waitUntil: 'domcontentloaded', timeout: 90000 });
  } catch (error) {
    navigation = `${error.name}: ${String(error.message).slice(0, 120)}`;
  }
  report.media.navigation = navigation;
  step('navigate', { url: SITE, navigation });

  // The site reloads itself once (age-gate cookie set then refresh), which destroys
  // the execution context under a waiting evaluate. Poll tolerantly instead of
  // holding a single waitForFunction.
  async function pageState() {
    try {
      return await page.evaluate(() => ({
        url: location.href.slice(0, 120),
        readyState: document.readyState,
        bodyLength: (document.body?.innerText || '').length,
        links: document.querySelectorAll('a[href*="view_video.php"]').length,
        splash: /I am 18 or older/i.test(document.body?.innerText || ''),
        videos: document.querySelectorAll('video').length
      }));
    } catch {
      return null;
    }
  }

  let gate = null;
  if (DIRECT_MEDIA) {
    // Chrome renders a media URL in its own player; there is no splash or grid.
    step('direct-media', { url: SITE, host: SITE_HOST });
    for (let attempt = 0; attempt < 40; attempt += 1) {
      gate = await pageState();
      if (gate && gate.videos > 0) break;
      await sleep(2000);
    }
    step('direct-media-videos', { videos: gate?.videos ?? 0 });
  } else {
    const gateDeadline = Date.now() + 75000;
    while (Date.now() < gateDeadline) {
      gate = await pageState();
      if (gate && (gate.splash || gate.links > 0)) break;
      await sleep(2000);
    }
    step('gate', gate ? { url: gate.url, splash: gate.splash, links: gate.links, bodyLength: gate.bodyLength } : { unreachable: true });

    if (gate?.splash) {
      const consentTargets = [
        () => page.locator('a, button').filter({ hasText: /I am 18 or older/i }).last(),
        () => page.getByRole('button', { name: /^enter$/i }).first(),
        () => page.getByRole('button', { name: /^(i agree|accept|agree|continue)$/i }).first()
      ];
      for (const locate of consentTargets) {
        const control = locate();
        if (await control.count().catch(() => 0)) {
          await control.click({ timeout: 8000 }).catch(() => {});
          step('consent-accepted', { control: (await control.getAttribute('class').catch(() => '')) || 'anchor' });
          break;
        }
      }
      // The grid replaces the splash; wait for it, tolerating another reload.
      const gridDeadline = Date.now() + 60000;
      while (Date.now() < gridDeadline) {
        gate = await pageState();
        if (gate && gate.links > 0) break;
        await sleep(2000);
      }
      step('grid', { links: gate?.links ?? 0, bodyLength: gate?.bodyLength ?? 0 });
    }
  }

  const links = DIRECT_MEDIA ? [] : await page.locator('a[href*="view_video.php"]')
    .evaluateAll(items => [...new Set(items.map(item => item.href))].slice(0, 2))
    .catch(() => []);
  report.media.videoLinks = links.length;
  step('video-links', { found: links.length });

  const candidates = links.length ? links : [SITE];

  // The player mounts late, may be preceded by an ad slot, and the page can reload
  // once. Poll the video elements instead of waiting on one context-bound condition.
  async function videoSnapshot() {
    try {
      return await page.evaluate(() => [...document.querySelectorAll('video')].map((video, index) => ({
        index,
        readyState: video.readyState,
        networkState: video.networkState,
        duration: Number.isFinite(video.duration) ? Math.round(video.duration * 10) / 10 : null,
        videoWidth: video.videoWidth,
        videoHeight: video.videoHeight,
        clientWidth: video.clientWidth,
        paused: video.paused,
        error: video.error ? { code: video.error.code, message: String(video.error.message || '').slice(0, 120) } : null,
        src: video.currentSrc || video.src || '',
        srcHost: (() => { try { return video.currentSrc ? new URL(video.currentSrc).hostname : null; } catch { return null; } })(),
        isAd: /pre_videos|\/ad[s_-]?/i.test(video.currentSrc || ''),
        kind: (() => { try { const parts = video.currentSrc ? new URL(video.currentSrc).pathname.split('/') : []; return parts.length > 2 ? parts[parts.length - 2] : ''; } catch { return ''; } })()
      })));
    } catch {
      return [];
    }
  }

  // Rank by what is actually decoding AND travelling through the route. A third-party
  // ad network outside the routed domain set loads direct, so it proves nothing about
  // the tunnel even when it plays.
  function score(video) {
    return (video.routed ? 24 : -12) + (video.videoWidth > 0 ? 8 : 0) + (video.readyState >= 3 ? 4 : 0)
      + (video.duration > 60 ? 4 : 0) + (video.paused ? 0 : 3)
      + (video.src ? 1 : 0);
  }

  let videoState = null;
  async function rankedSnapshot() {
    const snapshot = await videoSnapshot();
    for (const video of snapshot) video.routed = isRoutedHost(video.srcHost);
    return snapshot.sort((left, right) => score(right) - score(left));
  }

  for (const href of candidates) {
    if (href !== SITE) {
      await page.goto(href, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    }
    // A pre-roll ad autoplays, then the content player replaces it. Wait passively:
    // clicking the player surface toggles pause and was stalling playback.
    const deadline = Date.now() + 110000;
    let snapshot = [];
    let clicked = false;
    const startedAt = Date.now();
    while (Date.now() < deadline) {
      snapshot = await rankedSnapshot();
      // A pre-roll ad decodes too. Stopping on it measures the ad, not the destination's own
      // player, which is the thing criterion 5 leaves open. Prefer a long-form element
      // (duration > 60 s) and only fall back to any playing video when the page has none.
      const content = snapshot.filter(video => !video.isAd && (video.duration ?? 0) > 60);
      if (content.some(video => video.videoWidth > 0 && video.readyState >= 2 && !video.paused)) break;
      const best = snapshot[0];
      // Stop at the first video that is genuinely decoding and running.
      if (!content.length && best && best.videoWidth > 0 && best.readyState >= 2 && !best.paused) break;
      if (snapshot.length && !clicked && Date.now() - startedAt > 25000
        && snapshot.every(video => video.paused && video.currentTime === 0)) {
        clicked = true;
        await page.evaluate(() => {
          const start = document.querySelector('.mgp_playIcon, [class*="playIcon"], [aria-label*="Play" i]');
          if (start) start.click();
        }).catch(() => {});
      }
      await sleep(3000);
    }
    snapshot = await rankedSnapshot();
    // Report the long-form element even when it is stalled: that is the honest measurement.
    const contentSnapshot = snapshot.filter(video => !video.isAd && (video.duration ?? 0) > 60);
    const chosen = contentSnapshot[0] || snapshot[0];
    if (chosen?.src) {
      videoState = chosen;
      report.media.videoCandidates = snapshot.length;
      report.media.contentPlayer = contentSnapshot.length > 0;
      break;
    }
  }
  report.media.videoElement = videoState;
  step('video-element', videoState
    ? {
      readyState: videoState.readyState,
      duration: videoState.duration ?? 'none',
      dimensions: `${videoState.videoWidth}x${videoState.videoHeight}`,
      srcHost: videoState.srcHost || 'blob-origin',
      ad: videoState.isAd,
      candidates: report.media.videoCandidates ?? 1
    }
    : { present: false });

  // Playback: count frames the compositor actually presented, which is the only
  // evidence that distinguishes "assets loaded" from "video plays".
  // `select` is the element's currentSrc, or the literal 'content' for the page's long-form
  // player: an ad and the content that follows it can be different elements, or the same one.
  async function measurePlayback(select, ms) {
    return page.evaluate(async ({ select, ms }) => {
      const videos = [...document.querySelectorAll('video')];
      const video = select === 'content'
        ? videos.find(candidate => Number.isFinite(candidate.duration) && candidate.duration > 60)
        : videos.find(candidate => candidate.currentSrc === select) || videos.find(candidate => candidate.currentSrc) || videos[0];
      if (!video) return { attempted: false, reason: 'no video element' };
      video.muted = true;
      let presented = 0;
      const mediaTimes = [];
      const onFrame = (_now, metadata) => {
        presented += 1;
        mediaTimes.push(Math.round(metadata.mediaTime * 100) / 100);
        if (presented < 900) video.requestVideoFrameCallback(onFrame);
      };
      video.requestVideoFrameCallback(onFrame);
      const before = video.currentTime;
      // play() does not settle while the media is stalled, so bound it.
      const started = await Promise.race([
        video.play().then(() => 'playing').catch(error => `${error.name}: ${error.message}`),
        new Promise(done => setTimeout(() => done('play-timeout'), 12000))
      ]);
      if (started !== 'playing' && video.readyState === 0) {
        return {
          attempted: true,
          played: false,
          playResult: started,
          readyState: video.readyState,
          networkState: video.networkState,
          videoError: video.error ? { code: video.error.code, message: String(video.error.message || '').slice(0, 120) } : null
        };
      }
      await new Promise(done => setTimeout(done, ms));
      const buffered = [];
      for (let index = 0; index < video.buffered.length; index += 1) {
        buffered.push([Math.round(video.buffered.start(index) * 100) / 100, Math.round(video.buffered.end(index) * 100) / 100]);
      }
      let quality = null;
      try {
        const stats = video.getVideoPlaybackQuality?.();
        if (stats) quality = { total: stats.totalVideoFrames, dropped: stats.droppedVideoFrames };
      } catch {}
      return {
        attempted: true,
        played: true,
        currentTimeStart: Math.round(before * 100) / 100,
        currentTimeEnd: Math.round(video.currentTime * 100) / 100,
        advancedSeconds: Math.round((video.currentTime - before) * 100) / 100,
        paused: video.paused,
        readyState: video.readyState,
        duration: Number.isFinite(video.duration) ? Math.round(video.duration * 10) / 10 : null,
        videoWidth: video.videoWidth,
        videoHeight: video.videoHeight,
        srcHost: (() => { try { return new URL(video.currentSrc).hostname; } catch { return null; } })(),
        buffered,
        bufferedSeconds: Math.round(buffered.reduce((total, range) => total + (range[1] - range[0]), 0) * 10) / 10,
        framesPresented: presented,
        frameMediaTimes: mediaTimes.slice(0, 3),
        quality
      };
    }, { select, ms }).catch(error => ({ attempted: true, played: false, error: String(error.message).slice(0, 160) }));
  }

  let playback = { attempted: false };
  if (videoState) {
    playback = await measurePlayback(videoState.src, PLAY_MS);
    report.playback = playback;
    const frames = playback.framesPresented ?? 0;
    const advanced = playback.advancedSeconds ?? 0;
    const ok = frames > 0 && advanced >= 2;
    step('playback', {
      result: ok ? 'proven' : 'unproven',
      frames: frames,
      advanced: `${advanced}s`,
      buffered: `${playback.bufferedSeconds ?? 0}s`,
      duration: playback.duration ?? 'none',
      srcHost: playback.srcHost ?? 'none'
    });
  }

  // The destination's own player mounts after the pre-roll. Measuring only the ad answers the
  // wrong question, so when an ad was measured, wait for a long-form element and measure that.
  if (!DIRECT_MEDIA && !report.media.contentPlayer) {
    const contentDeadline = Date.now() + Number(process.env.PROXMAN_MEDIA_CONTENT_MS || 90000);
    let candidate = null;
    while (Date.now() < contentDeadline) {
      candidate = await page.evaluate(() => [...document.querySelectorAll('video')]
        .map(video => ({
          duration: Number.isFinite(video.duration) ? Math.round(video.duration * 10) / 10 : 0,
          readyState: video.readyState,
          videoWidth: video.videoWidth,
          src: (video.currentSrc || '').slice(0, 120)
        }))
        .find(video => video.duration > 60 && !/pre_videos|\/ad[s_-]?/i.test(video.src)) || null).catch(() => null);
      if (candidate) break;
      await sleep(3000);
    }
    if (candidate) {
      report.media.contentPlayer = true;
      report.media.contentElement = candidate;
      report.contentPlayback = await measurePlayback('content', PLAY_MS);
      step('content-playback', {
        result: (report.contentPlayback.framesPresented ?? 0) > 0 ? 'proven' : 'unproven',
        duration: candidate.duration,
        readyState: candidate.readyState,
        frames: report.contentPlayback.framesPresented ?? 0,
        advanced: `${report.contentPlayback.advancedSeconds ?? 0}s`,
        error: report.contentPlayback.videoError ? `media ${report.contentPlayback.videoError.code}` : 'none'
      });
    } else {
      step('content-playback', { result: 'absent', waitedMs: Number(process.env.PROXMAN_MEDIA_CONTENT_MS || 90000) });
    }
  }

  report.media.responses = {
    total: mediaResponses.length,
    ok: mediaResponses.filter(item => item.status >= 200 && item.status < 400).length,
    failed: mediaResponses.filter(item => item.status >= 400).length,
    hosts: [...new Set(mediaResponses.map(item => item.host))].slice(0, 8),
    samples: mediaResponses.slice(0, 8)
  };
  step('cdn', {
    responses: report.media.responses.total,
    ok: report.media.responses.ok,
    failed: report.media.responses.failed,
    hosts: report.media.responses.hosts.join(',')
  });

  // Page-side attribution: what the player asked the network for, what came back, and what it
  // did with the bytes. Collected here so a stalled player has a cause instead of a shrug.
  const mediaTracker = await page.evaluate(() => window.__proxmanMediaTracker || null).catch(() => null);
  // A client-side abort (the page cancelling an image, script or segment as it navigates or
  // closes a player) is not a routing failure. Only a network-layer failure through the route
  // or a proxy's own answer counts as ours.
  const PROXY_ANSWERS = new Set([407, 502, 504]);
  const routingFailures = failedRequests.filter(item => item.routed
    && (!/ERR_ABORTED|ERR_BLOCKED_BY_CLIENT/i.test(item.error) || PROXY_ANSWERS.has(Number((/^HTTP (\d+)/.exec(item.error) || [])[1]))));
  report.diagnostics = {
    mediaSource: mediaTracker,
    failedCount: failedRequests.length,
    routedFailures: routingFailures.length,
    aborts: failedRequests.filter(item => /ERR_ABORTED|ERR_BLOCKED_BY_CLIENT/i.test(item.error)).length,
    failures: failedRequests.slice(0, 20),
    consoleErrors: consoleErrors.slice(0, 10)
  };
  step('diagnostics', {
    sourceBuffers: mediaTracker?.created ?? 0,
    appends: mediaTracker?.appends ?? 0,
    appendedBytes: mediaTracker?.bytes ?? 0,
    appendErrors: mediaTracker?.errors?.length ?? 0,
    failedRequests: failedRequests.length,
    routingFailures: routingFailures.length,
    aborts: report.diagnostics.aborts
  });

  // Read bytes of the actual media resource from inside the page, so the transfer
  // is subject to the profile's proxy configuration rather than the host's routing.
  // The player streams through MSE, so the element's currentSrc is a blob: URL; the
  // bytes to fetch are the CDN segments the player itself requested.
  const rangeTarget = mediaUrls.find(url => /\.(mp4|m4s|webm|ts)(\?|$)/i.test(url)) || mediaUrls[0] || null;
  if (rangeTarget) {
    const ranged = await page.evaluate(async url => {
      const started = performance.now();
      try {
        const response = await fetch(url, { headers: { Range: 'bytes=0-524287' }, credentials: 'omit', signal: AbortSignal.timeout(25000) });
        const buffer = await response.arrayBuffer();
        return {
          status: response.status,
          bytes: buffer.byteLength,
          contentType: response.headers.get('content-type') || '',
          contentRange: response.headers.get('content-range') || '',
          elapsedMs: Math.round(performance.now() - started)
        };
      } catch (error) {
        return { error: `${error.name}: ${error.message}`.slice(0, 160), elapsedMs: Math.round(performance.now() - started) };
      }
    }, rangeTarget);
    ranged.host = (() => { try { return new URL(rangeTarget).hostname; } catch { return 'invalid'; } })();
    report.media.rangeFetch = ranged;
    step('range-fetch', {
      host: ranged.host,
      status: ranged.status ?? 'error',
      bytes: ranged.bytes ?? 0,
      contentRange: ranged.contentRange || 'none'
    });
  } else {
    step('range-fetch', { skipped: 'no CDN media segment observed' });
  }

  // Exit check: the page reads Cloudflare's trace through the route while this process
  // reads the same endpoint directly. Different addresses mean the media host's traffic
  // shares the routed path rather than slipping out direct.
  const trace = async viaBrowser => {
    try {
      if (viaBrowser) {
        return await page.evaluate(async () => {
          const response = await fetch('https://www.cloudflare.com/cdn-cgi/trace', { cache: 'no-store', signal: AbortSignal.timeout(20000) });
          const text = await response.text();
          const ip = /(?:^|\n)ip=([^\n]+)/.exec(text)?.[1] || null;
          const country = /(?:^|\n)loc=([^\n]+)/.exec(text)?.[1] || null;
          return { ip, country };
        });
      }
      const response = await fetch('https://www.cloudflare.com/cdn-cgi/trace', { signal: AbortSignal.timeout(20000) });
      const text = await response.text();
      return { ip: /(?:^|\n)ip=([^\n]+)/.exec(text)?.[1] || null, country: /(?:^|\n)loc=([^\n]+)/.exec(text)?.[1] || null };
    } catch (error) {
      return { ip: null, country: null, error: String(error.message).slice(0, 100) };
    }
  };
  const routedExit = await trace(true);
  const directExit = await trace(false);
  report.exit = { routed: routedExit, direct: directExit, differs: Boolean(routedExit.ip && directExit.ip && routedExit.ip !== directExit.ip) };
  step('exit', { routed: `${routedExit.ip || 'none'}/${routedExit.country || '?'}`, direct: `${directExit.ip || 'none'}/${directExit.country || '?'}`, differs: report.exit.differs });

  // The measured element is the long-form player when one was found, otherwise whatever played.
  const effective = report.contentPlayback?.attempted ? report.contentPlayback : report.playback;
  const frames = effective.framesPresented ?? 0;
  const advanced = effective.advancedSeconds ?? 0;
  const decoded = (effective.videoWidth ?? 0) > 0;
  // An MSE player's currentSrc is a blob: URL, which has no host, so the route cannot be read
  // off the element at all. The proof then has to come from the segments: at least one media
  // response from a routed host succeeded, and the ranged fetch went through the same route.
  const blobSource = /^blob:/i.test(report.media.videoElement?.src || '');
  const routedSegments = mediaResponses.filter(item => isRoutedHost(item.host) && item.status >= 200 && item.status < 400).length;
  const routedSource = isRoutedHost(effective.srcHost) || (report.media.contentPlayer && routedSegments > 0);
  report.media.transport = { blobSource, routedSegments };
  const rangeOk = Boolean(report.media.rangeFetch && report.media.rangeFetch.bytes > 0);
  const exitOk = report.exit.differs;
  // Pass requires the played stream to come from a routed host, the bytes to come back
  // through the route, and the routed exit address to differ from the direct one.
  const contentVideo = (effective.duration ?? 0) > 60;
  report.ok = Boolean(frames > 0 && advanced >= 2 && decoded && routedSource && rangeOk && exitOk);
  // When playback is not proven, name the cause instead of calling the site intermittent:
  // a failed request through the route is ours to fix, an absent append is the page's own
  // decision, and appends without playback means the bytes arrived and did not decode.
  const mseAppends = report.diagnostics?.mediaSource?.appends ?? 0;
  const stall = frames > 0 && advanced >= 2 ? 'none'
    : report.diagnostics?.routedFailures > 0 ? 'routed-request-failed'
      : mseAppends === 0 ? 'no-segments-appended'
        : 'segments-appended-without-playback';
  report.stall = stall;
  // Criterion 5's open question is the destination's own player, not the pre-roll ad. Say which
  // one was measured, so an ad PASS can never be quoted as a long-form-player PASS.
  const contentVerdict = !report.media.contentPlayer ? 'absent'
    : frames > 0 && advanced >= 2 && decoded ? 'proven' : 'stalled';
  report.content = { present: Boolean(report.media.contentPlayer), verdict: contentVerdict };
  report.finishedAt = new Date().toISOString();
  console.log(`CONTENT ${contentVerdict}${report.media.contentPlayer ? ` duration=${effective.duration ?? 'none'} readyState=${effective.readyState ?? 'none'} frames=${frames}` : ''}`);
  console.log(`RESULT ${report.ok ? 'PASS' : 'FAIL'} frames=${frames} advanced=${advanced}s decoded=${decoded} routed=${routedSource} exitDiffers=${exitOk} duration=${effective.duration ?? 'none'} contentVideo=${contentVideo} rangeBytes=${report.media.rangeFetch?.bytes ?? 0} mseAppends=${mseAppends} stall=${stall} routedSegments=${routedSegments}`);
} catch (error) {
  report.ok = false;
  report.errors.push(String(error.stack || error.message).slice(0, 600));
  console.log(`RESULT FAIL error=${String(error.message).slice(0, 200)}`);
} finally {
  if (JSON_OUT) writeFileSync(JSON_OUT, `${JSON.stringify(report, null, 2)}\n`);
  if (context) await context.close().catch(() => {});
  if (profileDir) await rm(profileDir, { recursive: true, force: true }).catch(() => {});
}
process.exit(report.ok ? 0 : 1);

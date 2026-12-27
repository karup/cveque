// A small Chrome DevTools Protocol driver for the end-to-end checks and the
// screenshots. No npm packages: raw CDP over WebSocket, plus network request
// tracking so tests can assert that no request went out.
import { spawn } from 'node:child_process';
import { writeFileSync, mkdtempSync, existsSync, rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// A free port, asked from the system: bind a server to port 0, read the port
// the system gave it, let it go. Never a random guess: two Chrome at once on
// one random debug port would answer for each other, and the pages would hang.
async function freePort() {
  const srv = net.createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  await new Promise((resolve) => srv.close(resolve));
  return port;
}

export function findChrome() {
  // The Chrome of the machine: the standard places of Windows, built from the
  // program folders the system names (so a Chrome that is not on C: is found
  // too), then the Chrome of the user, then the usual places of macOS and
  // Linux. No path of one machine stands in the repo.
  const chromeUnder = (root) =>
    root ? path.join(root, 'Google', 'Chrome', 'Application', 'chrome.exe') : null;
  const candidates = [
    process.env.CHROME_PATH,
    chromeUnder(process.env['PROGRAMFILES']),
    chromeUnder(process.env['PROGRAMFILES(X86)']),
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Google/Chrome/Application/chrome.exe') : null,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

const VK = {
  ArrowLeft: 37,
  ArrowUp: 38,
  ArrowRight: 39,
  ArrowDown: 40,
  PageUp: 33,
  PageDown: 34,
  Home: 36,
  End: 35,
  Backspace: 8,
  Enter: 13,
  Tab: 9,
  Escape: 27,
};

export async function open(url, { w = 1360, h = 1000, dark = false } = {}) {
  const chrome = findChrome();
  if (!chrome) throw new Error('no Chrome found');
  // Chrome sometimes misses a random debug port; try a fresh one rather than
  // failing the whole run
  let proc = null;
  let profile = null;
  let ws = null;
  let target = null;
  for (let attempt = 0; attempt < 4 && !target; attempt++) {
    const port = await freePort();
    profile = mkdtempSync(path.join(os.tmpdir(), 'cdp-'));
    proc = spawn(chrome, [
      '--headless=new',
      '--disable-gpu',
      '--remote-debugging-port=' + port,
      '--user-data-dir=' + profile,
      'about:blank',
    ], { stdio: 'ignore' });
    for (let i = 0; i < 50 && !target; i++) {
      await sleep(150);
      try {
        target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((x) => x.type === 'page');
      } catch {
        // not up yet
      }
    }
    if (!target) {
      try {
        proc.kill();
      } catch {
        // already gone
      }
      try {
        rmSync(profile, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
      } catch {
        // Chrome may still hold a handle for a moment
      }
      proc = null;
      profile = null;
    }
  }
  if (!target) throw new Error('Chrome did not open a debugging port');
  const cleanup = () => {
    if (ws) {
      try {
        ws.close();
      } catch {
        // already closed
      }
      ws = null;
    }
    if (proc) proc.kill();
    if (profile) {
      try {
        rmSync(profile, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
      } catch {
        // Chrome may still hold a handle for a moment; nothing else to do
      }
    }
  };
  try {
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve) => (ws.onopen = resolve));
  let id = 0;
  const wait = new Map();
  const log = [];
  const requests = [];
  // a few checks (the repo answers) listen to protocol events, so every event
  // is also passed to the handlers a check registered with page.on
  const eventHandlers = new Map();
  ws.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.id) {
      wait.get(message.id)?.(message);
      wait.delete(message.id);
    } else if (message.method === 'Runtime.exceptionThrown') {
      log.push('EXC ' + (message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text));
    } else if (message.method === 'Log.entryAdded') {
      log.push(message.params.entry.level + ' ' + message.params.entry.text + ' ' + (message.params.entry.url || ''));
    } else if (message.method === 'Network.requestWillBeSent') {
      requests.push({ method: message.params.request.method, url: message.params.request.url });
    }
    for (const handler of eventHandlers.get(message.method) || []) handler(message.params);
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      // a closed page gets no command: the ask is moot, and a throw here would
      // be an unhandled rejection of a part that only meant to close the page
      if (!ws) {
        reject(new Error('the page is closed'));
        return;
      }
      wait.set(++id, resolve);
      ws.send(JSON.stringify({ id, method, params }));
    });
  for (const domain of ['Page', 'Runtime', 'Log', 'DOM', 'Network']) await send(domain + '.enable');
  await send('Emulation.setDeviceMetricsOverride', {
    width: w,
    height: h,
    deviceScaleFactor: 1,
    mobile: w < 600,
  });
  await send('Emulation.setEmulatedMedia', {
    features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }],
  });
  // the page must believe it is focused, and touch must make pointer events,
  // or the keyboard and the touch tests cannot run headless
  await send('Emulation.setFocusEmulationEnabled', { enabled: true });
  await send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  // E2E_SLOW=3 makes the page three times slower, as a small machine does: it
  // shows the checks that read the page before it is ready
  const slow = Number(process.env.E2E_SLOW) || 1;
  if (slow > 1) await send('Emulation.setCPUThrottlingRate', { rate: slow });
  await send('Page.navigate', { url });
  await sleep(1200);
  // The page's asks of the data are now messages to its worker, not calls to a
  // server. Count them, so a check can tell that a score went to the worker and
  // that a bad value sent none. The hook lives on the prototype, so a worker
  // made before it is counted too.
  await send('Runtime.evaluate', {
    expression: `(() => {
      try {
        if (window.__cpvHooked) return;
        window.__cpvHooked = true;
        window.__cpvMsgs = [];
        const orig = Worker.prototype.postMessage;
        Worker.prototype.postMessage = function (message) {
          try { window.__cpvMsgs.push(message && message.fn); } catch (e) {}
          return orig.apply(this, arguments);
        };
      } catch (e) {}
    })()`,
  });

  const ev = async (expression) => {
    const res = await send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.result.exceptionDetails) return 'ERR ' + res.result.exceptionDetails.exception?.description;
    return res.result.result.value;
  };

  return {
    send,
    ev,
    log,
    requests,
    // register a handler for one protocol event (the repo answers use Fetch)
    on: (method, handler) => {
      if (!eventHandlers.has(method)) eventHandlers.set(method, []);
      eventHandlers.get(method).push(handler);
    },
    // the new meaning of a "score request": a score message to the worker. It
    // reads the page's message log, so it is async.
    scoreRequests: async () => {
      const res = await send('Runtime.evaluate', {
        expression: `Array.isArray(window.__cpvMsgs) ? window.__cpvMsgs.filter((fn) => fn === 'score').length : 0`,
        returnByValue: true,
      });
      const value = res.result && res.result.result && res.result.result.value;
      return typeof value === 'number' ? value : 0;
    },
    shot: async (file, full) => {
      // .webp files come out smaller, which keeps the screenshots lean
      const webp = file.endsWith('.webp');
      const res = await send('Page.captureScreenshot', {
        format: webp ? 'webp' : 'png',
        quality: webp ? 85 : undefined,
        captureBeyondViewport: !!full,
      });
      let data = res.result && res.result.data;
      // webp ends at 16,383 px: of a taller page (the 620-row list on a
      // phone, for one) the first 6,000 px are kept
      if (!data && webp) {
        const top = await send('Page.captureScreenshot', {
          format: 'webp',
          quality: 85,
          captureBeyondViewport: true,
          clip: { x: 0, y: 0, width: w, height: 6000, scale: 1 },
        });
        data = top.result && top.result.data;
      }
      if (!data) {
        throw new Error('the screenshot could not be taken: ' + JSON.stringify(res.error || {}));
      }
      writeFileSync(file, Buffer.from(data, 'base64'));
    },
    mouse: (type, x, y) =>
      send('Input.dispatchMouseEvent', {
        type,
        x,
        y,
        button: 'left',
        buttons: type === 'mouseReleased' ? 0 : 1,
        clickCount: 1,
      }),
    touch: (type, x, y) =>
      send('Input.dispatchTouchEvent', {
        type,
        touchPoints: type === 'touchEnd' ? [] : [{ x, y, radiusX: 1, radiusY: 1, force: 1 }],
      }),
    key: async (k) => {
      // Enter carries its character, else a form is never submitted by it
      const text = k === 'Enter' ? '\r' : k.length === 1 ? k : undefined;
      await send('Input.dispatchKeyEvent', {
        type: 'keyDown',
        key: k,
        code: k.length === 1 ? 'Digit' + k : k,
        windowsVirtualKeyCode: VK[k] ?? k.toUpperCase().charCodeAt(0),
        text,
      });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', key: k, code: k.length === 1 ? 'Digit' + k : k, windowsVirtualKeyCode: VK[k] ?? k.toUpperCase().charCodeAt(0) });
    },
    file: async (selector, filePath) => {
      // by the object of the field: the node ids of a document go stale when
      // another document answer lands in between
      const end = Date.now() + 15000;
      let field;
      while (!(field = (await send('Runtime.evaluate', { expression: `document.querySelector(${JSON.stringify(selector)})` })).result?.result?.objectId)) {
        if (Date.now() > end) throw new Error('no field ' + selector);
        await sleep(100);
      }
      const set = await send('DOM.setFileInputFiles', { objectId: field, files: [filePath] });
      if (set.error) throw new Error('the file did not reach ' + selector + ': ' + set.error.message);
      return set;
    },
    close: () => cleanup(),
  };
  } catch (err) {
    cleanup();
    throw err;
  }
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

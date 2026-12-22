// The script of the local worker end-to-end check page (local-worker-page.html).
// It starts the local API over the export the check serves at /data/ and
// measures the page while the API works. Not part of the site.

import { createLocalApi } from '/site/local.js';

// The API: the worker starts from a file of the site, the data comes from the
// export the check serves at /data/.
const api = createLocalApi({ baseUrl: '/data/' });
window.__api = api;

// The long tasks of the page: anything over 50 ms is a block of the page.
window.__longTasks = [];
try {
  const observer = new PerformanceObserver((list) => {
    for (const entry of list.getEntries()) {
      window.__longTasks.push({ start: entry.startTime, duration: entry.duration });
    }
  });
  observer.observe({ entryTypes: ['longtask'] });
} catch {
  // the browser has no long task watch; the heartbeat below stands in
}

// The heartbeat: the gap between its beats is the block of the page.
window.__gap = 0;
window.__last = performance.now();
const beat = () => {
  const now = performance.now();
  window.__gap = Math.max(window.__gap, now - window.__last);
  window.__last = now;
  requestAnimationFrame(beat);
};
requestAnimationFrame(beat);

window.__mem = () =>
  performance.memory
    ? { used: performance.memory.usedJSHeapSize, total: performance.memory.totalJSHeapSize }
    : null;

// The runs the check times. Each resets the heartbeat gap and marks the long
// tasks before it, so the check can read the block of this phase.
window.__phase = () => {
  window.__gap = 0;
  window.__mark = window.__longTasks.length;
};
window.__scoreRun = async (ids, thresholds) => {
  window.__phase();
  const began = performance.now();
  const answer = await api.score(ids, thresholds);
  return {
    ms: performance.now() - began,
    rows: answer.results.length,
    gap: window.__gap,
    longTasks: window.__longTasks.slice(window.__mark),
  };
};
window.__lookupRun = async (systems) => {
  window.__phase();
  const began = performance.now();
  const answer = await api.lookup(systems, { facts: true });
  let named = 0;
  for (const system of answer.systems) {
    named += system.affected.length + system.maybe.length;
  }
  return {
    ms: performance.now() - began,
    systems: answer.systems.length,
    named,
    results: answer.results.length,
    gap: window.__gap,
    longTasks: window.__longTasks.slice(window.__mark),
  };
};

document.getElementById('state').textContent = 'ready';
window.__ready = true;

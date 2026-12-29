// start.js: the first script of the page, a small classic one (no module, no
// import), in the head before the stylesheet and app.js. The public host
// answers 503 for one file now and then and is fine a second later. When a
// <script> or a <link rel="stylesheet"> of the page does not load, the page
// loads again by itself once, after about one second, with its address and its
// # part. A second failure within one minute, whatever fails, only shows the
// line "Part of the page did not load." and the button "Load again" at the top
// of <main>, so two failures in a row never loop. When sessionStorage cannot
// be read or written there is no reload by itself, only the line and the
// button. Nothing is sent anywhere, nothing is logged.

(function () {
  'use strict';

  // The key of what is remembered, in the style of the page's other keys
  // (site/keys.js); the value is only the time, in milliseconds.
  const KEY = 'cveque-start-reload';
  // No second reload by itself within one minute, whatever fails.
  const GAP_MS = 60 * 1000;
  // The page loads again after about one second.
  const RETRY_MS = 1000;

  let failed = false; // a script or a stylesheet failed in this load
  let handled = false; // the one answer of this load is already given
  let bare = false; // the stylesheet is what failed: the page stands without it

  // sessionStorage, or null when it cannot be read or written: then no reload
  // by itself. The probe write and removal keeps the check honest for a
  // storage that refuses writes.
  function storage() {
    try {
      const s = window.sessionStorage;
      const probe = KEY + '-probe';
      s.setItem(probe, '1');
      s.removeItem(probe);
      return s;
    } catch (e) {
      return null;
    }
  }

  // The age of the remembered time in milliseconds; Infinity when nothing is
  // remembered, -1 when the storage cannot be read.
  function ageOf(s) {
    try {
      const value = s.getItem(KEY);
      if (value === null || value === '') return Infinity;
      const time = Number(value);
      if (!Number.isFinite(time)) return Infinity;
      return Date.now() - time;
    } catch (e) {
      return -1;
    }
  }

  // The line and the button, at the top of <main>, made with textContent and
  // createElement. They work and are readable without app.js, and also
  // without the stylesheet. When <main> is not there yet, the wait is for
  // DOMContentLoaded. Without the stylesheet the logos of the header fill the
  // screen, so the line then stands first of all.
  function show() {
    const put = () => {
      const place = bare ? document.body : document.querySelector('main');
      if (!place || document.querySelector('.start-failed')) return;
      const box = document.createElement('div');
      box.className = 'start-failed';
      box.setAttribute('role', 'alert');
      const line = document.createElement('p');
      line.textContent = 'Part of the page did not load.';
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn';
      button.textContent = 'Load again';
      button.addEventListener('click', () => {
        window.location.reload();
      });
      box.appendChild(line);
      box.appendChild(button);
      place.insertBefore(box, place.firstChild);
      // the browser keeps its place when something comes in above
      if (bare) box.scrollIntoView();
    };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', put, { once: true });
    } else {
      put();
    }
  }

  // A failed <script> or <link rel="stylesheet"> of this page. A picture or
  // an error thrown by running code is none of its business.
  function isFailedFile(target) {
    if (!target || typeof target.tagName !== 'string') return false;
    const tag = target.tagName.toUpperCase();
    if (tag === 'SCRIPT') return true;
    if (tag !== 'LINK') return false;
    const rel = target.rel == null ? '' : String(target.rel).toLowerCase();
    return rel.indexOf('stylesheet') !== -1;
  }

  function onError(event) {
    if (!isFailedFile(event && event.target)) return;
    failed = true;
    if (event.target.tagName.toUpperCase() === 'LINK') bare = true;
    if (handled) return;
    handled = true;
    const s = storage();
    const age = s === null ? -1 : ageOf(s);
    if (age === -1 || age < GAP_MS) {
      // No reload by itself: the storage cannot be read or written, or a
      // reload already happened within the minute. Only the line and the
      // button, then.
      show();
      return;
    }
    try {
      s.setItem(KEY, String(Date.now()));
    } catch (e) {
      show();
      return;
    }
    // The address with its # part and its query stays: reload loads it as it
    // is. Once, after about one second.
    window.setTimeout(() => {
      window.location.reload();
    }, RETRY_MS);
  }

  // The error of a resource that did not load fires on the element, not on
  // window, and does not bubble; the capture phase at window sees it.
  window.addEventListener('error', onError, true);

  function forget() {
    if (failed) return;
    try {
      const s = storage();
      if (s) s.removeItem(KEY);
    } catch (e) {
      // never fatal
    }
  }

  // What app.js calls at the end of init(): the page has started. The
  // remembered time goes away, so a failure tomorrow in the same tab gets its
  // own try. Only once every file of this load has answered (the load event)
  // and none failed: a stylesheet that fails each time, however late, must
  // never make the page load itself again and again.
  window.__cvequeStart = {
    started: () => {
      if (document.readyState === 'complete') forget();
      else window.addEventListener('load', forget, { once: true });
    },
  };
})();

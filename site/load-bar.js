// The one load of the visit: the first list or the first lookup of a visit
// loads a few large files from /data/. This module shows that one load while
// it runs: a 3 px line at the lower edge of the header, the words of the date
// slot while the files come, and a role="status" line for screen readers.
// Nothing shows for a load shorter than 500 ms: the wait runs from the first
// piece of the first file, and the line shows only when a load still runs at
// the end of the wait. The line goes away 200 ms after the last file; fail()
// takes it away at once when a load of the data fails, and the banner tells.
// Everything the module writes is text; it holds no data of its own and it
// never moves the page: the line lies over the edge of the header, position
// absolute.

const SHOW_AFTER_MS = 500; // nothing shows for a shorter load
const HIDE_AFTER_MS = 200; // the line rests a moment after the last file
const WORDS = 'Loading the CVE table, once per visit';
const SAY_LOADING = 'Loading the CVE table, once per visit.';
const SAY_LOADED = 'Loaded.';

/**
 * startLoadBar({api}) watches the loads of the data through api.onProgress
 * and shows the one load when it runs longer than the wait. It gives back
 * {setDate, fail}: the page hands the date of the data to setDate, and calls
 * fail when a load of the data fails, and the bar goes away at once. With no
 * header, no date slot or no api, the module does nothing and says nothing,
 * and setDate still writes the date where it can.
 */
export function startLoadBar({ api } = {}) {
  const header = document.querySelector('header.bar');
  const dateSlot = document.getElementById('data-from');
  if (!header || !dateSlot || !api || typeof api.onProgress !== 'function') {
    return {
      setDate(text) {
        const node = document.getElementById('data-from');
        if (node) node.textContent = text;
      },
      fail() {},
    };
  }

  const line = document.createElement('div');
  line.className = 'cpv-loadbar';
  line.hidden = true;
  line.setAttribute('role', 'progressbar');
  line.setAttribute('aria-valuemin', '0');
  line.setAttribute('aria-valuemax', '100');
  line.setAttribute('aria-valuenow', '0');
  line.setAttribute('aria-label', 'Loading the CVE table');
  const fill = document.createElement('div');
  fill.className = 'cpv-loadbar-fill';
  line.append(fill);
  header.append(line);

  const status = document.createElement('div');
  status.className = 'visually-hidden';
  status.setAttribute('role', 'status');
  header.append(status);

  // idle: nothing runs and no wait is on. waiting: a load ran, the wait is
  // on, the bar is not shown yet. shown: the bar stands. resting: the load
  // is done, the line goes in a moment; a new load in that moment cancels
  // the going. active tells whether a load runs right now.
  let state = 'idle';
  let active = false;
  let saved = ''; // the text of the date slot before the words
  let lastPct = 0; // the whole percent the line shows now
  let soFar = null; // {loaded, total} of the last message, for the moment the line appears
  let showTimer = 0;
  let hideTimer = 0;

  function paint(loaded, total) {
    const pct = total > 0 ? Math.round((Math.min(loaded, total) / total) * 100) : 0;
    lastPct = Math.max(0, Math.min(100, pct));
    line.setAttribute('aria-valuenow', String(lastPct));
    fill.style.setProperty('width', lastPct + '%');
  }

  function tuckAway() {
    hideTimer = 0;
    if (state !== 'resting') return;
    state = 'idle';
    line.hidden = true;
    lastPct = 0;
    line.setAttribute('aria-valuenow', '0');
    fill.style.setProperty('width', '0%');
    dateSlot.textContent = saved;
    status.textContent = SAY_LOADED;
  }

  function showNow() {
    state = 'shown';
    saved = dateSlot.textContent === WORDS ? saved : dateSlot.textContent;
    dateSlot.textContent = WORDS;
    status.textContent = SAY_LOADING;
    // what was loaded during the wait counts: the line never starts at 0 then
    if (soFar) paint(soFar.loaded, soFar.total);
    line.hidden = false;
  }

  function onProgressMessage(progress) {
    // The worker's messages: an object while files load, null when nothing
    // loads any more. A wrong shape is dropped, never painted.
    if (!progress || typeof progress !== 'object') {
      active = false;
      if (state === 'shown') {
        // the last file settled: a line with a number in it completes first,
        // and both go a moment later; a line still at its start goes away as
        // it is
        state = 'resting';
        if (lastPct > 0) {
          lastPct = 100;
          line.setAttribute('aria-valuenow', '100');
          fill.style.setProperty('width', '100%');
        }
        window.clearTimeout(hideTimer);
        hideTimer = window.setTimeout(tuckAway, HIDE_AFTER_MS);
      }
      return;
    }
    const loaded = Number(progress.loaded);
    const total = Number(progress.total);
    if (!Number.isFinite(loaded) || loaded < 0) return;
    if (!Number.isFinite(total) || total < 0) return;
    active = true;
    soFar = { loaded, total };
    if (state === 'idle') {
      // the wait runs from the first load of the visit, whatever the loads
      // in between do: the line shows only if one still runs at its end
      state = 'waiting';
      showTimer = window.setTimeout(() => {
        showTimer = 0;
        if (state !== 'waiting') return;
        if (active) showNow();
        else state = 'idle';
      }, SHOW_AFTER_MS);
      return;
    }
    if (state === 'resting') {
      // a new load began while the last line was on its way out
      window.clearTimeout(hideTimer);
      hideTimer = 0;
      state = 'shown';
    }
    if (state === 'shown') paint(loaded, total);
  }

  const takeAway = api.onProgress(onProgressMessage);

  return {
    /**
     * setDate(text) gives the module the date of the data, as the page reads
     * it from the meta. While the line stands, the words hold the slot and
     * the date is kept for the end; otherwise the slot takes it at once.
     */
    setDate(text) {
      if (state === 'shown' || state === 'resting') {
        saved = text;
        return;
      }
      dateSlot.textContent = text;
    },
    fail() {
      // A load of the data failed: the bar goes away at once, the banner
      // tells, and the date slot keeps what it had.
      window.clearTimeout(showTimer);
      window.clearTimeout(hideTimer);
      showTimer = 0;
      hideTimer = 0;
      if (state === 'idle') return;
      state = 'idle';
      active = false;
      lastPct = 0;
      line.hidden = true;
      line.setAttribute('aria-valuenow', '0');
      fill.style.setProperty('width', '0%');
      dateSlot.textContent = saved;
      status.textContent = '';
    },
  };
}
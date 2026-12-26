// Part 41: the drawing on a phone: it stands in the page under the counters,
// for looking and tapping; nothing drags; the stored choices stay for wide.
// estimate: 40 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
  // --- the phone at 390: the picture stands in the page ---------------------
  const ph = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
  try {
    await waitFor(ph, `!document.getElementById('env-empty').hidden`);
    await ph.ev(`document.getElementById('empty-example').click()`);
    await waitFor(ph, `document.querySelectorAll('#map-area .tile').length > 0`, 15000);
    await waitFor(ph, `!!document.querySelector('#env-title .h-answer')`, 15000);
    await sleep(400);
    const geo = await ph.ev(`(() => {
      const map = document.getElementById('env-map');
      const area = document.getElementById('map-area');
      const fix = document.getElementById('fix-list');
      const tiles = [...document.querySelectorAll('#map-area .tile')];
      const names = [...document.querySelectorAll('#map-area .tile-name')];
      const vis = (n) => !!(n && n.offsetParent !== null);
      const r = map.getBoundingClientRect();
      const fr = fix.getBoundingClientRect();
      const boxes = (nodes) => nodes.map((n) => n.getBoundingClientRect());
      const lies = (list) => {
        for (let i = 0; i < list.length; i++) {
          for (let j = i + 1; j < list.length; j++) {
            const a = list[i];
            const b = list[j];
            if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) return true;
          }
        }
        return false;
      };
      return {
        systems: JSON.parse(localStorage.getItem('cveque-environment')).systems.length,
        tiles: tiles.length,
        mapOn: !map.hidden && r.height > 0,
        above: r.bottom <= fr.top + 1,
        scrollX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        dock: vis(document.querySelector('.map-dock')),
        switches: [...document.querySelectorAll('#map-bar .seg')].some(vis),
        pause: vis(document.getElementById('map-pause')),
        mean: vis(document.getElementById('map-mean')),
        above2: document.getElementById('map-pause').getBoundingClientRect().bottom <= r.top + 1 &&
          document.getElementById('map-mean').getBoundingClientRect().bottom <= r.top + 1,
        touchArea: getComputedStyle(area).touchAction,
        touchTile: tiles.length ? getComputedStyle(tiles[0]).touchAction : '',
        tileMin: tiles.length ? Math.min(...tiles.map((t) => t.getBoundingClientRect().width)) : 0,
        mapOpen: document.body.classList.contains('map-open'),
        foot: vis(document.querySelector('.env-foot')),
        bin: vis(document.getElementById('map-bin')),
        sugg: document.querySelectorAll('.tile-sugg').length,
        inside: tiles.every((t) => { const b = t.getBoundingClientRect(); return b.left >= r.left - 1 && b.right <= r.right + 1; }) &&
          names.every((n) => { const b = n.getBoundingClientRect(); return b.left >= r.left - 1 && b.right <= r.right + 1; }),
        tilesLie: lies(boxes(tiles)),
        namesLie: lies(boxes(names)),
      };
    })()`);
    check(
      'the phone shows the picture with a tile for every system',
      geo.mapOn && geo.tiles === geo.systems && geo.tiles >= 14,
      JSON.stringify(geo)
    );
    check('the picture stands above "What to fix first"', geo.above, 'map bottom vs fix top');
    check('the phone does not scroll sideways', geo.scrollX <= 0, String(geo.scrollX));
    check('the phone has no dock, no switch, no bin and no suggestions', !geo.dock && !geo.switches && !geo.bin && !geo.sugg, JSON.stringify([geo.dock, geo.switches, geo.bin, geo.sugg]));
    check('the pause and the meaning line stand above the picture', geo.pause && geo.mean && geo.above2, JSON.stringify([geo.pause, geo.mean, geo.above2]));
    check('the page scrolls from the picture and its tiles', geo.touchArea !== 'none' && geo.touchTile !== 'none', geo.touchArea + ' ' + geo.touchTile);
    check('the tiles stay big enough for a finger', geo.tileMin >= 44, String(geo.tileMin));
    check('no tile or name is cut or lies on another', geo.inside && !geo.tilesLie && !geo.namesLie, JSON.stringify([geo.inside, geo.tilesLie, geo.namesLie]));
    check('the body never wears map-open on a phone', !geo.mapOpen);
    check('the foot is visible on a phone', geo.foot);

    // --- resizes (the address bar of a phone hides) never cut a counter ------
    const cutAfter = await ph.ev(`(async () => {
      const out = [];
      for (let i = 0; i < 3; i++) {
        window.dispatchEvent(new Event('resize'));
        await new Promise((r) => setTimeout(r, 120));
        out.push([...document.querySelectorAll('#env-counters .counter-label')].filter((n) => n.scrollWidth > n.clientWidth + 1).length);
      }
      return out;
    })()`);
    check('no counter is cut after a resize', cutAfter.length === 3 && cutAfter.every((n) => n === 0), JSON.stringify(cutAfter));

    // --- the motion rests while the picture is scrolled out of sight --------
    const frames = async () => {
      await ph.ev(`(() => { window.__n = 0; if (!window.__raf) { window.__raf = window.requestAnimationFrame; window.requestAnimationFrame = (f) => { window.__n++; return window.__raf.call(window, f); }; } })()`);
      await sleep(500);
      return ph.ev('window.__n');
    };
    await ph.ev(`document.getElementById('env-map').scrollIntoView()`);
    await sleep(300);
    const seen = await frames();
    await ph.ev(`window.scrollTo(0, document.documentElement.scrollHeight)`);
    await sleep(300);
    const away = await frames();
    await ph.ev(`document.getElementById('env-map').scrollIntoView()`);
    await sleep(300);
    const again = await frames();
    check('the motion rests while the picture is out of sight', seen > 5 && away <= 1 && again > 5, JSON.stringify({ seen, away, again }));

    // --- a tap opens the card -----------------------------------------------
    const tap = await ph.ev(`(() => {
      const ids = [...document.querySelectorAll('#map-area .tile')].map((t) => t.dataset.id);
      for (const id of ids) {
        const tile = document.querySelector('.tile[data-id="' + id + '"]');
        if (tile) tile.click();
        const card = document.getElementById('map-card');
        if (card && !card.hidden && card.querySelectorAll('.map-first-row').length > 0 && card.querySelector('[data-focus-key^="card-ver-"]')) {
          const a = document.activeElement;
          return {
            id,
            rows: card.querySelectorAll('.map-first-row').length,
            focus: a ? a.tagName : '',
            inField: !!(a && (a.tagName === 'INPUT' || a.tagName === 'TEXTAREA')),
            name: card.querySelector('h2') ? card.querySelector('h2').textContent : '',
          };
        }
      }
      return null;
    })()`);
    check('a tap opens the card with its CVEs and the version field', !!tap && tap.rows > 0 && !tap.inField, JSON.stringify(tap));
    check('the focus goes to the heading, not into a field', !!tap && tap.focus === 'H2', JSON.stringify(tap && tap.focus));

    // --- close works: the button, Escape, a tap on the empty picture --------
    const byButton = await ph.ev(`(() => {
      document.querySelector('.map-card-close').click();
      return document.getElementById('map-card').hidden;
    })()`);
    await ph.ev(`document.querySelector('#map-area .tile').click()`);
    await sleep(200);
    const openAgain = await ph.ev(`!document.getElementById('map-card').hidden`);
    await ph.key('Escape');
    await sleep(200);
    const byEsc = await ph.ev(`document.getElementById('map-card').hidden`);
    await ph.ev(`document.querySelector('#map-area .tile').click()`);
    await sleep(200);
    await ph.ev(`document.getElementById('map-area').click()`);
    await sleep(200);
    const byTap = await ph.ev(`document.getElementById('map-card').hidden`);
    check('the card closes by its button, by Escape and by a tap on the empty picture', byButton && openAgain && byEsc && byTap, JSON.stringify({ byButton, openAgain, byEsc, byTap }));

    // --- removing a system in the lists removes its tile; undo brings it back
    await ph.ev(`document.querySelector('#run-list .sys .sys-open').click()`);
    await sleep(200);
    const removed = await ph.ev(`(() => {
      const btn = document.querySelector('#run-list [data-focus-key^="rm2-"]');
      if (!btn) return null;
      const id = btn.dataset.focusKey.slice(4);
      const before = document.querySelectorAll('#map-area .tile').length;
      btn.click();
      return { id, before, gone: !document.querySelector('.tile[data-id="' + id + '"]'), tiles: document.querySelectorAll('#map-area .tile').length };
    })()`);
    await sleep(300);
    check('removing a system in the lists removes its tile', !!removed && removed.gone && removed.tiles === removed.before - 1, JSON.stringify(removed));
    await ph.ev(`document.getElementById('env-undo').click()`);
    await sleep(300);
    const undone = await ph.ev(`!!document.querySelector('.tile[data-id="' + ${JSON.stringify(removed && removed.id)} + '"]')`);
    check('undo brings the tile back', undone === true, String(undone));
  } finally {
    ph.close();
  }

  // --- with nothing but the internet the picture stays hidden, and an add in
  // the lists shows in the picture at once -----------------------------------
  const blank = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
  try {
    await waitFor(blank, `!document.getElementById('env-empty').hidden`);
    await blank.ev(`document.getElementById('empty-blank').click()`);
    await sleep(300);
    const hidden = await blank.ev(`(() => ({
      map: document.getElementById('env-map').hidden,
      pause: document.getElementById('map-pause').hidden,
      cols: !document.getElementById('env-cols').hidden,
    }))()`);
    check(
      'with nothing but the internet the picture stays hidden',
      hidden.map && hidden.pause && hidden.cols,
      JSON.stringify(hidden)
    );
    await blank.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitFor(blank, `(() => { const opts = [...document.querySelectorAll('#add-listbox [role=option]')]; return opts.some((o) => /Moodle/.test(o.textContent)); })()`, 8000);
    await blank.key('Enter');
    await waitFor(blank, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
    await sleep(300);
    const shown = await blank.ev(
      `!document.getElementById('env-map').hidden && document.querySelectorAll('#map-area .tile').length === 2`
    );
    check('an add in the lists shows in the picture at once', shown === true, String(shown));
  } finally {
    blank.close();
  }

  // --- a phone on its side: as wide as a small window, but low and with a
  // finger, so the page must scroll from the picture there too ---------------
  const side = await open(servers.main + '/?theme=light#environment', { w: 844, h: 390 });
  try {
    await side.send('Emulation.setTouchEmulationEnabled', { enabled: true });
    await waitFor(side, `!document.getElementById('env-empty').hidden`);
    await side.ev(`document.getElementById('empty-example').click()`);
    await waitFor(side, `document.querySelectorAll('#map-area .tile').length > 0`, 15000);
    await waitFor(side, `!!document.querySelector('#env-title .h-answer')`, 15000);
    await side.ev(`document.getElementById('env-map').scrollIntoView()`);
    await sleep(400);
    const at = await side.ev(`(() => {
      const b = [...document.querySelectorAll('#map-area .tile')].map((t) => t.getBoundingClientRect()).find((r) => r.top > 230 && r.bottom < innerHeight);
      return b ? { x: b.left + b.width / 2, y: b.top + b.height / 2, from: scrollY } : null;
    })()`);
    if (at) {
      await side.touch('touchStart', at.x, at.y);
      for (let i = 1; i <= 10; i++) {
        await side.touch('touchMove', at.x, at.y - i * 18);
        await sleep(16);
      }
      await side.touch('touchEnd');
      await sleep(500);
    }
    const s = await side.ev(`({
      y: scrollY,
      mapOpen: document.body.classList.contains('map-open'),
      lists: !document.getElementById('env-cols').hidden,
      scrollX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    })`);
    check(
      'a phone on its side scrolls the page from a tile, with the lists below',
      !!at && s.y - at.from > 80 && !s.mapOpen && s.lists && s.scrollX <= 0,
      JSON.stringify({ at, s })
    );
  } finally {
    side.close();
  }

  // --- the wide window at 1440: the drawing, the dock and the switches -------
  const wide = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 900 });
  try {
    await waitFor(wide, `!document.getElementById('env-empty').hidden`);
    await wide.ev(`document.getElementById('empty-example').click()`);
    await waitFor(wide, `document.querySelectorAll('#map-area .tile').length > 0`, 15000);
    await sleep(400);
    const w = await wide.ev(`({
      map: !document.getElementById('env-map').hidden,
      colsHidden: document.getElementById('env-cols').hidden,
      dock: !!document.querySelector('.map-dock') && document.querySelector('.map-dock').offsetParent !== null,
      drawingBtn: document.getElementById('form-drawing').offsetParent !== null,
      listsBtn: document.getElementById('form-lists').offsetParent !== null,
      arrange: document.querySelector('#map-bar [data-arrange="layers"]').offsetParent !== null,
      pause: document.getElementById('map-pause').offsetParent !== null,
      open: document.body.classList.contains('map-open'),
      tiles: document.querySelectorAll('#map-area .tile').length,
    })`);
    check(
      'the wide window keeps the drawing, the dock and the switches',
      w.map && w.colsHidden && w.dock && w.drawingBtn && w.listsBtn && w.arrange && w.pause && w.open && w.tiles >= 14,
      JSON.stringify(w)
    );
  } finally {
    wide.close();
  }

  // --- resizing 390 to 1000 and back keeps the stored choice -----------------
  const rot = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
  try {
    await waitFor(rot, `!document.getElementById('env-empty').hidden`);
    await rot.ev(`document.getElementById('empty-example').click()`);
    await waitFor(rot, `document.querySelectorAll('#run-list .sys').length > 0`);
    await sleep(400);
    const keys0 = await rot.ev(`({ form: localStorage.getItem('cveque-env-form'), arrange: localStorage.getItem('cveque-env-arrange') })`);
    // the phone never writes the choices, whatever is tapped
    await rot.ev(`document.querySelector('#map-area .tile').click()`);
    await sleep(200);
    const keys1 = await rot.ev(`({ form: localStorage.getItem('cveque-env-form'), arrange: localStorage.getItem('cveque-env-arrange') })`);
    check(
      'the phone writes neither choice',
      keys0.form === null && keys0.arrange === null && keys1.form === null && keys1.arrange === null,
      JSON.stringify([keys0, keys1])
    );
    // 1000 px is wide: the drawing stands by default, the lists can be chosen
    await rot.send('Emulation.setDeviceMetricsOverride', { width: 1000, height: 900, deviceScaleFactor: 1, mobile: false });
    await sleep(500);
    const atWide = await rot.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`);
    await rot.ev(`document.getElementById('form-lists').click()`);
    await sleep(300);
    const storedForm = await rot.ev(`localStorage.getItem('cveque-env-form')`);
    // back to the phone: the picture stands, the stored choice waits
    await rot.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await sleep(500);
    const atPhone = await rot.ev(`!document.getElementById('env-map').hidden && !document.getElementById('env-cols').hidden`);
    const stillForm = await rot.ev(`localStorage.getItem('cveque-env-form')`);
    // and wide again: the lists stand, as stored
    await rot.send('Emulation.setDeviceMetricsOverride', { width: 1000, height: 900, deviceScaleFactor: 1, mobile: false });
    await sleep(500);
    const atWide2 = await rot.ev(`document.getElementById('env-map').hidden && !document.getElementById('env-cols').hidden`);
    check(
      'resizing 390 to 1000 and back keeps the stored choice',
      atWide && storedForm === 'lists' && atPhone && stillForm === 'lists' && atWide2,
      JSON.stringify({ atWide, storedForm, atPhone, stillForm, atWide2 })
    );
    // the arrangement the wide window stores does not reach the phone: the
    // picture wears layers there, and the choice waits for the wide window
    await rot.ev(`document.getElementById('form-drawing').click()`);
    await sleep(300);
    await rot.ev(`document.querySelector('#map-bar [data-arrange="urgency"]').click()`);
    await sleep(300);
    await rot.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await sleep(500);
    const phoneLayers = await rot.ev(`(() => {
      const tops = new Set([...document.querySelectorAll('#map-area .tile')].map((t) => t.style.top));
      return tops.size;
    })()`);
    check('the phone wears layers whatever the wide window stored', phoneLayers > 0 && phoneLayers <= 8, 'tops: ' + phoneLayers);
    await rot.send('Emulation.setDeviceMetricsOverride', { width: 1000, height: 900, deviceScaleFactor: 1, mobile: false });
    await sleep(500);
    const wideUrgency = await rot.ev(`document.querySelector('#map-bar [data-arrange="urgency"]').getAttribute('aria-pressed') === 'true'`);
    check('the stored arrangement waits for the wide window', wideUrgency);
  } finally {
    rot.close();
  }
}
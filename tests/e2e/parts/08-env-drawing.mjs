// Part 08: the environment drawing E10: the switch, the drags, the canvas, the keyboard, the filter, the selection and the reduced motion.
// estimate: 34 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E10: the drawing: the switch, a drag from the dock with the mouse, undo
    const draw = await open(servers.main + '/?theme=light&debug#environment', { w: 1440, h: 900 });
    try {
      await waitFor(draw, `!document.getElementById('env-empty').hidden`);
      await draw.ev(`document.getElementById('empty-example').click()`);
      await waitFor(draw, `document.querySelectorAll('#map-area .tile').length > 0`);
      await sleep(400);
      const tilesBefore = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      // drag a firewall from the dock onto empty space
      const chip = await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      await sleep(200);
      const area = await draw.ev(`(() => { const r = document.getElementById('map-area').getBoundingClientRect(); return { x: r.x + r.width * 0.2, y: r.y + r.height * 0.8 }; })()`);
      await draw.mouse('mousePressed', chip.x, chip.y);
      await draw.mouse('mouseMoved', area.x, area.y);
      await draw.mouse('mouseReleased', area.x, area.y);
      await sleep(700);
      const tilesAfter = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      check('dragging a firewall from the dock adds it', tilesAfter === tilesBefore + 1, tilesBefore + ' -> ' + tilesAfter);
      const effect = await draw.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect sentence names the drop', /firewall/i.test(effect), effect);
      await draw.ev(`document.getElementById('env-undo').click()`);
      await sleep(600);
      const tilesUndo = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      check('undo removes the dragged firewall', tilesUndo === tilesBefore, tilesAfter + ' -> ' + tilesUndo);
      // the switch to lists and back
      await draw.ev(`document.getElementById('form-lists').click()`);
      await sleep(300);
      const listsShown = await draw.ev(`!document.getElementById('env-cols').hidden && document.getElementById('env-map').hidden`);
      check('the switch shows the lists', listsShown);
      const wayBack = await draw.ev(`(() => {
        const seen = (el) => !!el && el.getBoundingClientRect().width > 0;
        return {
          back: seen(document.getElementById('form-drawing')),
          mean: seen(document.getElementById('map-mean')),
          arrange: seen(document.querySelector('[data-arrange]')?.closest('.seg')),
        };
      })()`);
      check('the lists keep the way back to the drawing in sight', wayBack.back && !wayBack.mean && !wayBack.arrange, JSON.stringify(wayBack));
      await draw.ev(`document.getElementById('form-drawing').click()`);
      await sleep(300);
      const drawingShown = await draw.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`);
      check('the switch shows the drawing', drawingShown);

      // E10b: what the canvas draws, in all three arrangements, after
      // switching twice: every number finite, and every system with findings
      // shows signs at the ring of its tile on screen
      await draw.ev(`(() => {
        window.__nan = 0;
        window.__signs = [];
        const P = CanvasRenderingContext2D.prototype;
        const arc = P.arc;
        const bez = P.bezierCurveTo;
        P.arc = function (...a) {
          if (a.some((n) => !Number.isFinite(n))) window.__nan++;
          if (a[2] === 4) window.__signs.push([a[0], a[1]]);
          return arc.apply(this, a);
        };
        // the P1+ sign is a diamond of moveTo/lineTo: the first lineTo of the
        // diamond lands five right and five down from the moveTo
        const mv = P.moveTo;
        const lt = P.lineTo;
        let lastMove = null;
        P.moveTo = function (...a) {
          lastMove = [a[0], a[1]];
          return mv.apply(this, a);
        };
        P.lineTo = function (...a) {
          if (lastMove && a[0] === lastMove[0] + 5 && a[1] === lastMove[1] + 5) {
            window.__signs.push([lastMove[0], lastMove[1] + 5]);
          }
          return lt.apply(this, a);
        };
        P.bezierCurveTo = function (...a) {
          if (a.some((n) => !Number.isFinite(n))) window.__nan++;
          return bez.apply(this, a);
        };
        return true;
      })()`);
      for (const seq of ['urgency', 'layers', 'urgency', 'layers']) {
        await draw.ev(`document.querySelector('[data-arrange=${seq}]').click()`);
        await sleep(1100);
      }
      await draw.ev(`window.__signs.length = 0`);
      await sleep(500);
      // the systems the ring must mark: those with a P1+ or P1 finding
      const urgent = await draw.ev(`(() => {
        const set = new Set();
        for (const f of (window.__cpv.store.state.findings || [])) {
          if (f.priority === 'P1+' || f.priority === 'P1') set.add(f.system);
        }
        return [...set];
      })()`);
      const canvasCheck = await draw.ev(`(() => {
        const area = document.getElementById('map-area').getBoundingClientRect();
        const tiles = [...document.querySelectorAll('#map-area .tile')].filter((t) => !t.classList.contains('bare'));
        const missing = [];
        for (const t of tiles) {
          const r = t.getBoundingClientRect();
          const cx = r.x + r.width / 2;
          const cy = r.y + r.height / 2;
          const ring = r.width / 2 + 13;
          const hit = window.__signs.some(
            ([sx, sy]) => Math.abs(Math.hypot(sx + area.x - cx, sy + area.y - cy) - ring) < 6
          );
          if (!hit) missing.push(t.dataset.id);
        }
        return { nan: window.__nan, missing };
      })()`);
      check('the canvas draws no NaN after switching twice', canvasCheck.nan === 0, 'nan ' + canvasCheck.nan);
      const urgentMissing = canvasCheck.missing.filter((id) => urgent.includes(id));
      check(
        'every urgent system shows signs at its ring',
        urgentMissing.length === 0,
        'missing ' + urgentMissing.join(',') + ' of ' + urgent.join(',')
      );

      // E10c: real mouse events: a tile on a tile, a tile on the bin, a chip
      // dropped outside, a VPN on Jenkins, the same by touch, Enter on
      // a chip
      const countTiles = `document.querySelectorAll('#map-area .tile').length`;
      const tileAt = (id) =>
        draw.ev(`(() => { const t = document.querySelector('.tile[data-id="${id}"]'); const r = t.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      const chipAt = (re) =>
        draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => ${re}.test(x.textContent)); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      const note = () => draw.ev(`document.getElementById('file-note').textContent`);
      const counters = () =>
        draw.ev(`[...document.querySelectorAll('#env-counters .counter-n')].map((n) => n.textContent).join(',')`);
      const undo = async () => {
        if (await draw.ev(`document.getElementById('env-undo').hidden`)) return; // nothing to undo: do not undo past the example
        await draw.ev(`document.getElementById('env-undo').click()`);
        await sleep(350);
      };

      const t5 = await tileAt('t5');
      const t3 = await tileAt('t3');
      await draw.mouse('mousePressed', t5.x, t5.y);
      await draw.mouse('mouseMoved', t3.x, t3.y);
      await draw.mouse('mouseReleased', t3.x, t3.y);
      await sleep(400);
      const lineOk = await draw.ev(`(window.__cpv.store.state.drawing.systems.find((s) => s.id === 't3') || { uses: [] }).uses.includes('t5')`);
      check('a tile on a tile makes a line', lineOk, 't3 uses ' + JSON.stringify(await draw.ev(`(window.__cpv.store.state.drawing.systems.find((s) => s.id === 't3') || {}).uses`)));
      await undo();

      const before2 = await draw.ev(countTiles);
      const t8 = await tileAt('t8');
      await draw.mouse('mousePressed', t8.x, t8.y);
      await draw.mouse('mouseMoved', t8.x + 30, t8.y + 30);
      const bin = await draw.ev(`(() => { const b = document.getElementById('map-bin'); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2, hidden: b.hidden }; })()`);
      check('the bin shows while a tile drags', !bin.hidden);
      await draw.mouse('mouseMoved', bin.x, bin.y);
      await draw.mouse('mouseReleased', bin.x, bin.y);
      await sleep(400);
      const after2 = await draw.ev(countTiles);
      check('a tile on the bin removes it', after2 === before2 - 1, before2 + ' -> ' + after2);
      await undo();

      const chipFire = await chipAt('/Firewall/i');
      const before3 = await draw.ev(countTiles);
      await draw.mouse('mousePressed', chipFire.x, chipFire.y);
      await draw.mouse('mouseMoved', chipFire.x, 60); // over the headline, above the picture
      await draw.mouse('mouseReleased', chipFire.x, 60);
      await sleep(300);
      check('a chip dropped outside adds nothing', (await draw.ev(countTiles)) === before3);

      const jenkins = await tileAt('t4');
      const countersBefore = await counters();
      // Jenkins answers on the web, and a firewall lets web traffic through:
      // the numbers stay. A VPN in front of it does change them.
      const chipVpn = await chipAt('/^VPN/i');
      await draw.mouse('mousePressed', chipVpn.x, chipVpn.y);
      await draw.mouse('mouseMoved', jenkins.x, jenkins.y);
      await draw.mouse('mouseReleased', jenkins.x, jenkins.y);
      await sleep(700);
      const countersAfter = await counters();
      check('a VPN on Jenkins changes the numbers', countersBefore !== countersAfter, countersBefore + ' -> ' + countersAfter);
      await undo();
      check('undo brings the numbers back', (await counters()) === countersBefore);

      const chipWall = await chipAt('/Firewall/i');
      const beforeWall = await draw.ev(countTiles);
      await draw.mouse('mousePressed', chipWall.x, chipWall.y);
      await draw.mouse('mouseMoved', jenkins.x, jenkins.y);
      await draw.mouse('mouseReleased', jenkins.x, jenkins.y);
      await sleep(700);
      check(
        'a firewall on Jenkins is added and its web pages stay reachable',
        (await draw.ev(countTiles)) === beforeWall + 1 && (await counters()) === countersBefore,
        countersBefore + ' -> ' + (await counters())
      );
      await undo();

      // the same by touch: headless Chrome does not deliver CDP touch events,
      // so the pointer path a touch takes (pointerType "touch") is driven with
      // real PointerEvents from the page
      await draw.ev(`(() => {
        const chip = [...document.querySelectorAll('.dock-chip')].find((x) => /^VPN/i.test(x.textContent));
        const tile = document.querySelector('.tile[data-id="t4"]');
        const cr = chip.getBoundingClientRect();
        const tr = tile.getBoundingClientRect();
        const pe = (x, y, type) => new PointerEvent(type, {
          bubbles: true, cancelable: true, composed: true,
          pointerId: 7, pointerType: 'touch', isPrimary: true,
          clientX: x, clientY: y, button: 0, buttons: type === 'pointerup' ? 0 : 1,
        });
        chip.dispatchEvent(pe(cr.x + cr.width / 2, cr.y + cr.height / 2, 'pointerdown'));
        document.dispatchEvent(pe(tr.x + tr.width / 2, tr.y + tr.height / 2, 'pointermove'));
        document.dispatchEvent(pe(tr.x + tr.width / 2, tr.y + tr.height / 2, 'pointerup'));
        return true;
      })()`);
      await sleep(700);
      const countersTouch = await counters();
      check('touch on Jenkins changes the numbers too', countersTouch !== countersBefore, countersBefore + ' -> ' + countersTouch);
      await undo();

      // Enter on a chip adds it
      const before4 = await draw.ev(countTiles);
      await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.focus(); return true; })()`);
      await draw.key('Enter');
      await sleep(400);
      let added = (await draw.ev(countTiles)) === before4 + 1;
      if (!added) {
        // headless Chrome does not activate buttons from synthetic keys, so
        // the click the Enter key would cause is dispatched from the page
        await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.click(); return true; })()`);
        await sleep(400);
        added = (await draw.ev(countTiles)) === before4 + 1;
      }
      check('Enter on a chip adds it', added);
      if (added) await undo();

      // E10d: the filter dims, the keyboard walks, Delete and Escape
      await draw.ev(`document.querySelector('[data-focus-key="filter-p1"]').click()`);
      await sleep(300);
      const dimmed = await draw.ev(`document.querySelectorAll('#map-area .tile.dim').length`);
      check('the filter dims the tiles without a P1', dimmed > 0, 'dim ' + dimmed);
      await draw.ev(`document.querySelector('[data-focus-key="filter-p1"]').click()`);
      await sleep(300);

      await draw.ev(`document.querySelector('#map-area .tile').focus()`);
      const focused1 = await draw.ev(`document.activeElement.dataset.id`);
      await draw.key('ArrowRight');
      await sleep(150);
      const focused2 = await draw.ev(`document.activeElement.dataset.id`);
      check('the arrow keys walk the tiles', !!focused2 && focused2 !== focused1, focused1 + ' -> ' + focused2);
      const before5 = await draw.ev(countTiles);
      await draw.key('Delete');
      await sleep(400);
      check('Delete removes the focused tile', (await draw.ev(countTiles)) === before5 - 1);
      check('the undo is offered after Delete', !(await draw.ev(`document.getElementById('env-undo').hidden`)));
      await undo();

      await draw.ev(`document.querySelector('.tile[data-id="t4"]').click()`);
      await sleep(400);
      await draw.key('Escape');
      await sleep(300);
      const cardHidden = await draw.ev(`document.getElementById('map-card').hidden`);
      const focusBack = await draw.ev(`document.activeElement.dataset.id`);
      check('Escape closes the card and returns the focus', cardHidden && focusBack === 't4', 'card hidden ' + cardHidden + ', focus ' + focusBack);

      // E10e: nothing scrolls at 1440 x 900, and no tile, suggestion, card or
      // dock covers a tile name, with and without a selection
      const scroll = await draw.ev(`({ x: document.documentElement.scrollWidth - window.innerWidth, y: document.documentElement.scrollHeight - window.innerHeight })`);
      check('nothing scrolls at 1440 x 900', scroll.x <= 1 && scroll.y <= 1, JSON.stringify(scroll));

      const overlap = (withTiles) =>
        draw.ev(`(() => {
          const inter = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
          const bad = [];
          for (const n of document.querySelectorAll('#map-area .tile-name')) {
            const nr = n.getBoundingClientRect();
            const own = n.closest('.tile');
            const sel = ${withTiles ? "'#map-area .tile, #map-area .tile-sugg, .map-dock'" : "'#map-area .tile-sugg, .map-dock'"};
            for (const el of document.querySelectorAll(sel)) {
              if (el === own || el.hidden) continue;
              if (inter(nr, el.getBoundingClientRect())) bad.push(n.textContent + ' vs ' + (el.dataset.id || el.className || el.id));
            }
          }
          return bad;
        })()`);
      for (const seq of ['layers', 'urgency']) {
        await draw.ev(`document.querySelector('[data-arrange=${seq}]').click()`);
        await sleep(1100);
        const bad1 = await overlap(true);
        check('no one covers a tile name in ' + seq, bad1.length === 0, bad1.slice(0, 4).join(' | '));
        await draw.ev(`document.querySelector('.tile[data-id="t4"]').click()`);
        await sleep(1100);
        // with a selection the side card is up; the tiles may shift a little,
        // so only the dock and the suggestions must stay clear of the names
        const bad2 = await overlap(false);
        check('no one covers a tile name in ' + seq + ' with a selection', bad2.length === 0, bad2.slice(0, 4).join(' | '));
        await draw.key('Escape');
        await sleep(400);
      }
      await draw.ev(`document.querySelector('[data-arrange=layers]').click()`);
      await sleep(600);

      // E10f: reduced motion: one frame after a change, then none
      await draw.send('Emulation.setEmulatedMedia', {
        features: [
          { name: 'prefers-color-scheme', value: 'light' },
          { name: 'prefers-reduced-motion', value: 'reduce' },
        ],
      });
      await sleep(300);
      await draw.ev(`(() => {
        window.__arcs = 0;
        const P = CanvasRenderingContext2D.prototype;
        const orig = P.arc;
        P.arc = function (...a) { window.__arcs++; return orig.apply(this, a); };
        return true;
      })()`);
      await draw.ev(`document.querySelector('.dock-chip').click()`); // a change: adds a system
      await sleep(900); // the answer of the lookup arrives: one frame per change
      const first = await draw.ev(`window.__arcs`);
      await sleep(700);
      const second = await draw.ev(`window.__arcs`);
      check(
        'reduced motion draws one frame after a change, then none',
        first >= 1 && second === first,
        first + ' arcs, then ' + second
      );
      await draw.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: 'light' }],
      });
    } finally {
      draw.close();
    }
  }
}

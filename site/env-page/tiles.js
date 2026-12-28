// The tiles: real buttons in the DOM over the canvas, one per system. The icon
// sits in the square and the name below it (not inside), with a halo in the
// background colour so a line behind it does not disturb. A tile is marked when
// selected, dimmed when the filter hides it, and gets a small check mark in the
// corner when nothing urgent is left. They work with a mouse, a pen, touch and
// the keyboard; the canvas stays hidden from assistive technology.

import { el, iconNode } from './dom.js';
import { isClean, isUnknownState, tileStateText, CLEAN_TEXT } from './clean.js';
import { branchIcon, displayName as repoName, entryFor } from './repo.js';
import { INTERNET } from '../env/graph.js';

// The name under a tile in the drawing, cut at 14 characters so no name lies
// over another when the drawing holds forty systems. The whole name goes with
// the card and the title of the tile, never only here.
export function tileLabel(name) {
  const s = String(name ?? '');
  return s.length > 14 ? s.slice(0, 13) + '…' : s;
}

export function createTiles(ctx) {
  let layer = null;

  function mount(host) {
    layer = el('div', 'map-tiles');
    host.append(layer);
  }

  // The name a screen reader gets: the system, what is left to fix or what is
  // missing, and whether the internet reaches it. Every state has its own true
  // text (site/env-page/clean.js), so an unchecked system is never called
  // "nothing urgent". The internet is not a system that is looked up, so it
  // carries no state text and no sign.
  function tileName(state, system, counts, reach) {
    if (system.kind === INTERNET) return system.name;
    // a repo system shows the name a person reads (owner/name beside a fork)
    const shown = repoName(state, system);
    const info = state.systemInfo && state.systemInfo.get(system.id);
    // a repo reads the one story of the list of the repos through its entry,
    // so the tile never says a second set of words
    const fix = tileStateText(info, counts, system.repo ? entryFor(state, system) : null);
    const could = (ctx.could().bySystem.get(system.id) || []).length;
    const maybe = could ? ', ' + could + ' CVEs could be yours' : '';
    const reachText = reach ? reach.text : '';
    return shown + ', ' + fix + maybe + (reachText ? ', ' + reachText : '');
  }

  function render(state, layout, opts) {
    if (!layer) return;
    const byId = new Map(state.drawing.systems.map((s) => [s.id, s]));
    const buttons = [];
    for (const [id, p] of layout.positions) {
      const system = byId.get(id);
      if (!system) continue;
      const counts = opts.countsOf(state, id);
      const reach = opts.reachOf(state, id);
      const btn = el('button', 'tile');
      btn.type = 'button';
      btn.dataset.id = id;
      btn.dataset.focusKey = 'tile-' + id;
      btn.style.left = p.x + 'px';
      btn.style.top = p.y + 'px';
      const face = (layout.sizes && layout.sizes.get(id)) || layout.size; // the square; the name hangs below it
      btn.style.width = face + 'px';
      btn.style.height = face + 'px';
      // the marks that scale with the tile (the check on the corner) read it
      btn.style.setProperty('--face', face + 'px');
      // centred by margin, so the transform is free for the glide
      btn.style.marginLeft = -face / 2 + 'px';
      btn.style.marginTop = -face / 2 + 'px';
      // each tile floats with its own phase, so they do not breathe in line
      let ph = 0;
      for (let i = 0; i < id.length; i++) ph = (ph + id.charCodeAt(i)) % 57;
      btn.style.animationDelay = -ph / 10 + 's';
      btn.setAttribute('aria-label', tileName(state, system, counts, reach));
      if (opts.selected === id) btn.classList.add('sel');
      if (opts.dimmed && opts.dimmed.has(id)) btn.classList.add('dim');
      // the tick is the one meaning of clean (site/env-page/clean.js): the
      // products looked up, the version understood, nothing affected and
      // nothing to check by hand. Everything else gets no tick, only its
      // rings and numbers. The internet is not looked up, so it gets neither.
      const info = state.systemInfo && state.systemInfo.get(id);
      const isInternet = system.kind === INTERNET;
      if (!isInternet && isClean(info, counts)) btn.classList.add('ok');
      // an unchecked system (no product, a product NVD does not know, a failed
      // or waiting lookup) carries the "?" sign, so it never looks clean
      if (!isInternet && isUnknownState(info)) btn.classList.add('unknown');
      // a P1+ to check by hand carries the same "?" sign in the P1+ colour:
      // the tile is not clean, and the attacked CVEs are real but not certain
      if (!isInternet && (counts.handP1plus || 0) > 0) btn.classList.add('hand1x');
      const total = counts.p1plus + counts.p1 + counts.p2 + counts.p3 + counts.p4 + counts.unscored;
      if (!total && !ctx.could().bySystem.has(id)) btn.classList.add('bare'); // no ring, the name sits closer
      // a repo system wears the branch sign, the others their own icon
      btn.append(
        system.repo ? branchIcon() : iconNode(system.kind, system.name, ctx.lineIcons)
      );
      const shown = repoName(state, system);
      const name = el('span', 'tile-name', tileLabel(shown));
      name.setAttribute('aria-hidden', 'true');
      // the whole name with the title, so the pointer says it too
      btn.title = shown;
      btn.append(name);
      btn.addEventListener('pointerdown', (ev) => ctx.startDrag(ev, { id }));
      btn.addEventListener('click', () => {
        if (ctx.justDropped && ctx.justDropped()) return; // the drop's click
        ctx.select(id);
      });
      buttons.push(btn);
    }
    // the tab order goes by row, left to right, so Tab walks the picture
    buttons.sort((a, b) => {
      const pa = layout.positions.get(a.dataset.id) || { x: 0, y: 0 };
      const pb = layout.positions.get(b.dataset.id) || { x: 0, y: 0 };
      return Math.round(pa.y / 48) - Math.round(pb.y / 48) || pa.x - pb.x;
    });
    layer.replaceChildren(...buttons);
  }

  return { mount, render };
}

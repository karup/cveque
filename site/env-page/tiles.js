// The tiles: real buttons in the DOM over the canvas, one per system. The icon
// sits in the square and the name below it (not inside), with a halo in the
// background colour so a line behind it does not disturb. A tile is marked when
// selected, dimmed when the filter hides it, and gets a small check mark in the
// corner when nothing urgent is left. They work with a mouse, a pen, touch and
// the keyboard; the canvas stays hidden from assistive technology.

import { el, iconNode } from './dom.js';

export function createTiles(ctx) {
  let layer = null;

  function mount(host) {
    layer = el('div', 'map-tiles');
    host.append(layer);
  }

  // The name a screen reader gets: the system, what is left to fix by
  // priority, and whether the internet reaches it.
  function tileName(state, system, counts, reach) {
    const urgent = counts.p1plus + counts.p1;
    const fix = urgent ? urgent + ' to fix first' : 'nothing urgent';
    const reachText = reach ? reach.text : '';
    return system.name + ', ' + fix + (reachText ? ', ' + reachText : '');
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
      // the check says "we looked, no P1+ or P1": only when we looked, the
      // system's CVEs are known (state ok), and nothing urgent is left
      const info = state.systemInfo && state.systemInfo.get(id);
      if (info && info.state === 'ok' && !counts.p1plus && !counts.p1) btn.classList.add('ok');
      const total = counts.p1plus + counts.p1 + counts.p2 + counts.p3 + counts.p4 + counts.unscored;
      if (!total) btn.classList.add('bare'); // no ring, the name sits closer
      btn.append(iconNode(system.kind, system.name, ctx.lineIcons));
      const name = el('span', 'tile-name', system.name);
      name.setAttribute('aria-hidden', 'true');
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

  function clear() {
    if (layer) layer.replaceChildren();
  }

  return { mount, render, clear };
}

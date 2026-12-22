// The dock: the tray at the bottom with a search field and the things to drag,
// sorted by group, and the ones that go well with the selected system first.
// Dragging a chip onto the picture adds it (or puts it in front of, or below,
// the tile it lands on); see drag.js.

import { el, iconNode } from './dom.js';

export function createDock(ctx) {
  let tray = null;
  let input = null;
  let items = null;

  function mount(host) {
    tray = el('div', 'map-dock');
    const left = el('button', 'dock-arrow', '‹');
    left.type = 'button';
    left.setAttribute('aria-label', 'Scroll the dock left');
    const right = el('button', 'dock-arrow', '›');
    right.type = 'button';
    right.setAttribute('aria-label', 'Scroll the dock right');
    input = el('input', 'dock-q');
    input.type = 'text';
    input.placeholder = 'Find';
    input.setAttribute('aria-label', 'Search the things to add');
    input.dataset.focusKey = 'dock-q';
    items = el('div', 'dock-items');
    tray.append(left, input, items, right);
    // the dock comes before the card in the tab order: tiles, dock, card
    const card = document.getElementById('map-card');
    if (card) host.insertBefore(tray, card);
    else host.append(tray);
    input.addEventListener('input', () => render(ctx.store.state, ctx.dockSort()));
    left.addEventListener('click', () => items.scrollBy({ left: -240, behavior: 'smooth' }));
    right.addEventListener('click', () => items.scrollBy({ left: 240, behavior: 'smooth' }));
    // the wheel scrolls sideways, and the fade lifts at the end
    items.addEventListener('wheel', (ev) => {
      if (Math.abs(ev.deltaY) > Math.abs(ev.deltaX)) {
        items.scrollLeft += ev.deltaY;
        ev.preventDefault();
      }
      fade();
    });
    items.addEventListener('scroll', fade);
  }

  function fade() {
    if (!items) return;
    const end = items.scrollLeft + items.clientWidth >= items.scrollWidth - 4;
    items.classList.toggle('at-end', end);
  }

  // The things that can be added, grouped; the ones that go well with the
  // selection first, then the rest by name.
  function render(state, sort) {
    if (!tray) return;
    const knowledge = state.knowledge;
    if (!knowledge) return;
    const needle = input.value.trim();
    // typing shows the names next to the icons
    tray.classList.toggle('typing', !!needle);
    let kinds;
    if (needle) {
      // everything the library search returns, in its order, up to 40
      kinds = knowledge.find(needle).slice(0, 40);
    } else {
      // the entities first, then the products, each by name
      const entities = [];
      const products = [];
      for (const id of knowledge.kinds()) {
        const entry = knowledge.get(id);
        if (!entry || entry.role === 'internet' || id === 'internet') continue;
        if (entry.cpe && entry.cpe.length) products.push(entry);
        else entities.push(entry);
      }
      const byName = (a, b) => a.name.localeCompare(b.name);
      entities.sort(byName);
      products.sort(byName);
      kinds = sort ? [...entities, ...products].sort(sort) : [...entities, ...products];
    }
    const iconFor = (entry) => {
      if (entry.icon) return entry.icon;
      const role = entry.role ? knowledge.get(entry.role) : null;
      return role ? role.icon : null;
    };
    const buttons = kinds.map((entry) => {
      const chip = el('button', 'dock-chip');
      chip.type = 'button';
      chip.dataset.kind = entry.id;
      chip.dataset.focusKey = 'dock-' + entry.id;
      chip.append(iconNode(entry.id, entry.name, ctx.lineIcons, iconFor(entry)));
      chip.title = entry.name;
      chip.setAttribute('aria-label', 'Add ' + entry.name);
      chip.append(el('span', 'dock-name', entry.name));
      chip.addEventListener('pointerdown', (ev) => ctx.startDrag(ev, { kind: entry.id }));
      // one handler for the adding: a mouse click and Enter or Space both land
      // here; a click right after a drop belongs to the drop
      chip.addEventListener('click', () => {
        if (ctx.justDropped && ctx.justDropped()) return;
        const selected = ctx.selectedId && ctx.selectedId();
        if (selected) ctx.dropOnTile(entry.id, selected);
        else ctx.dropOnEmpty(entry.id);
      });
      return chip;
    });
    items.replaceChildren(...buttons);
  }

  return { mount, render };
}

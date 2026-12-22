// The dock: the tray at the bottom with a search field and the things to drag,
// sorted by group, and the ones that go well with the selected system first.
// Dragging a chip onto the picture adds it (or puts it in front of, or below,
// the tile it lands on); see drag.js.

import { el, iconNode } from './dom.js';

// The things most people run, shown first in this order; the kinds that exist
// in the library. The rest of the dock follows, by group.
const FEATURED = [
  'firewall',
  'waf',
  'lb',
  'nginx',
  'windows',
  'linux',
  'docker',
  'postgres',
  'mysql',
  'jenkins',
  'gitlab',
  'wordpress',
];

export function createDock(ctx) {
  let tray = null;
  let input = null;
  let items = null;
  // the chip that carries tabindex 0: the dock is one Tab stop, a toolbar the
  // arrow keys walk, so the 200 chips are not 200 Tab stops before the card
  let dockAt = 0;

  function mount(host) {
    tray = el('div', 'map-dock');
    const left = el('button', 'dock-arrow', '‹');
    left.type = 'button';
    left.setAttribute('aria-label', 'Scroll the dock left');
    // the arrows scroll for the mouse; the keyboard walks with the arrow keys
    left.tabIndex = -1;
    const right = el('button', 'dock-arrow', '›');
    right.type = 'button';
    right.setAttribute('aria-label', 'Scroll the dock right');
    right.tabIndex = -1;
    input = el('input', 'dock-q');
    input.type = 'text';
    input.placeholder = 'Find';
    input.setAttribute('aria-label', 'Search the things to add');
    input.dataset.focusKey = 'dock-q';
    items = el('div', 'dock-items');
    items.setAttribute('role', 'toolbar');
    items.setAttribute('aria-label', 'Things to add');
    items.addEventListener('keydown', (ev) => {
      const chips = [...items.querySelectorAll('.dock-chip')];
      if (!chips.length) return;
      const at = chips.indexOf(document.activeElement);
      let next = -1;
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') next = at + 1;
      else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') next = at - 1;
      else if (ev.key === 'Home') next = 0;
      else if (ev.key === 'End') next = chips.length - 1;
      else return;
      ev.preventDefault();
      if (at < 0) next = 0;
      next = Math.min(chips.length - 1, Math.max(0, next));
      dockAt = next;
      chips[next].focus();
      chips[next].scrollIntoView({ block: 'nearest', inline: 'nearest' });
    });
    items.addEventListener('focusin', (ev) => {
      const at = [...items.querySelectorAll('.dock-chip')].indexOf(ev.target);
      if (at >= 0) dockAt = at;
    });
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

  // The things that can be added: the ones most people run first, then the
  // rest by group; the ones that go well with the selection float to the top.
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
      // the ones most people run first, in this order; then the rest by group,
      // each group by name. Products carry no group, so they follow the
      // entities. The sort below floats the ones that go well with the
      // selection to the top and keeps this order within (it is stable).
      const featured = [];
      const seen = new Set();
      for (const id of FEATURED) {
        const entry = knowledge.get(id);
        if (entry && id !== 'internet' && entry.role !== 'internet') {
          featured.push(entry);
          seen.add(id);
        }
      }
      const rest = [];
      for (const id of knowledge.kinds()) {
        const entry = knowledge.get(id);
        if (!entry || id === 'internet' || entry.role === 'internet' || seen.has(id)) continue;
        rest.push(entry);
      }
      const byGroup = (a, b) => {
        const ga = a.group || '\uffff';
        const gb = b.group || '\uffff';
        return ga.localeCompare(gb) || a.name.localeCompare(b.name);
      };
      rest.sort(byGroup);
      kinds = [...featured, ...rest];
      if (sort) kinds = kinds.slice().sort(sort);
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
    // one chip of the toolbar takes the Tab stop, the rest are reached with
    // the arrow keys
    if (dockAt > buttons.length - 1) dockAt = Math.max(0, buttons.length - 1);
    buttons.forEach((chip, i) => {
      chip.tabIndex = i === dockAt ? 0 : -1;
    });
    items.replaceChildren(...buttons);
  }

  return { mount, render };
}

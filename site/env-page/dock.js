// The dock: the tray at the bottom with a search field and the things to drag,
// sorted by group, and the ones that go well with the selected system first.
// Dragging a chip onto the picture adds it (or puts it in front of, or below,
// the tile it lands on); see drag.js.
//
// The field finds every product, the way the fields of the lists do: the
// built-in things answer at once from knowledge.find (no waiting, no
// flicker), the products of the data join when the search answers (150 ms
// after the last key; an answer that belongs to an older text is dropped, as
// combobox.js shows with its seq), and the last chip is always "Add '…'
// without a product", so a word nobody has still has a way in. The chips carry
// the option's data (kind, name, products), so a click, a key or a drop adds a
// data product with its products; the options come from the same helpers
// (options.js) the lists' fields use.

import { el, iconNode } from './dom.js';
import { productAnswer, freeOption, isFreeOption, capOptions, foundText, chipSource, askWhich } from './options.js';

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
  // the line only screen readers get: how many the search found, said once
  // per answer, not on every key
  let found = null;
  // the chip that carries tabindex 0: the dock is one Tab stop, a toolbar the
  // arrow keys walk, so the 200 chips are not 200 Tab stops before the card
  let dockAt = 0;
  // what the chips on screen answer while something is typed: the text, the
  // options behind them, whether the data answer for that text has arrived,
  // and the knowledge they were built with. searchSeq is the line of the
  // asks: an answer is kept only while its ask is still the latest one.
  let shownText = '';
  let shownOptions = null;
  let shownSettled = false;
  let shownKnowledge = null;
  let searchSeq = 0;
  let askTimer = null;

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
    input.placeholder = 'Add a system';
    input.setAttribute('aria-label', 'Add a system');
    input.dataset.focusKey = 'dock-q';
    found = el('span', 'visually-hidden');
    found.setAttribute('role', 'status');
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
    tray.append(left, input, found, items, right);
    // the dock comes before the card in the tab order: tiles, dock, card
    const card = document.getElementById('map-card');
    if (card) host.insertBefore(tray, card);
    else host.append(tray);
    input.addEventListener('input', onInput);
    input.addEventListener('keydown', onKey);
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

  // --- the search of the field --------------------------------------------

  // Every keystroke: the built-in things answer at once from knowledge.find,
  // as before (no waiting, no flicker), with the "without a product" chip
  // beside them; the products of the data join 150 ms after the last key. A
  // newer keystroke puts the ask in flight out of the line, so an answer that
  // arrives for an older text is dropped.
  function onInput() {
    const text = input.value.trim();
    clearTimeout(askTimer);
    askTimer = null;
    searchSeq += 1;
    shownText = text;
    shownSettled = false;
    shownKnowledge = ctx.store.state.knowledge;
    if (!text) {
      shownOptions = null;
      say('');
      render(ctx.store.state);
      return;
    }
    if (found && found.classList.contains('dock-ask')) say('');
    shownOptions = capOptions(immediate(text));
    render(ctx.store.state);
    const mine = searchSeq;
    askTimer = setTimeout(() => {
      askTimer = null;
      runSearch(text, mine);
    }, 150);
  }

  // The status line: a count is for screen readers only, a question stands on
  // the screen too, between the field and the chips it asks about.
  function say(text, question = false) {
    if (!found) return;
    found.className = question ? 'dock-ask' : 'visually-hidden';
    found.textContent = text;
  }

  // The options that answer at once: the knowledge's, in its order, and the
  // "without a product" chip, so a word nobody has still stands a way in.
  function immediate(text) {
    // no hits yet: the same answer, with the mark that tells a name from a guess
    const { options, labels } = productAnswer(ctx.store.state.knowledge, [], text);
    const out = [...options];
    const last = freeOption(text, labels);
    if (last) out.push(last);
    return out;
  }

  // One ask of the search: the answer is kept only while no newer text has
  // come (mine is the ask's place in the line), and the chips and the status
  // line are built from it. Gives the options, or null when the answer was
  // dropped or the search failed: then the built-in things and the last chip
  // stay, and no error box stands.
  async function runSearch(text, mine) {
    // the knowledge the answer is built with: if it lands later, the render
    // sees the difference and answers again from it
    const withKnowledge = ctx.store.state.knowledge;
    let answer = null;
    try {
      answer = await ctx.searchProducts(text, { addFree: true });
    } catch {
      answer = null;
    }
    if (mine !== searchSeq) return null; // an answer of an older text
    if (!Array.isArray(answer)) return null;
    shownOptions = capOptions(answer);
    shownSettled = true;
    shownKnowledge = withKnowledge;
    render(ctx.store.state);
    // said aloud once per answer, not on every key: the "without a product"
    // chip is a way in, not a find
    const counted = answer.filter((option) => !isFreeOption(option)).length;
    say(foundText(counted));
    return shownOptions;
  }

  // The field empty again: the dock comes back to its things, the status line
  // is quiet, and any answer in flight belongs to an older text now.
  function clearField() {
    input.value = '';
    shownText = '';
    shownOptions = null;
    shownSettled = false;
    shownKnowledge = null;
    clearTimeout(askTimer);
    askTimer = null;
    searchSeq += 1;
    say('');
  }

  // --- the keys of the field -------------------------------------------------

  // Enter adds the first chip, unless the first chip is a guess: then nothing
  // is added, the question stands in the line the reader hears, and the focus
  // goes to the first chip, as ArrowDown does; Enter on the chip adds it.
  // ArrowDown goes to the first chip; Escape empties the field. Enter before
  // the data has answered, with no built-in thing yet or only a guess, waits for the answer of
  // that text and then works on it; something for an older text is never added.
  function onKey(ev) {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      addFirst();
    } else if (ev.key === 'ArrowDown') {
      ev.preventDefault();
      const chips = [...items.querySelectorAll('.dock-chip')];
      if (chips.length) {
        dockAt = 0;
        chips[0].focus();
        chips[0].scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    } else if (ev.key === 'Escape') {
      if (input.value) {
        ev.preventDefault();
        clearField();
        render(ctx.store.state);
      }
    }
  }

  async function addFirst() {
    const text = input.value.trim();
    if (!text) return;
    let options = shownOptions || [];
    if (!shownSettled && (!options.some((option) => !isFreeOption(option)) || askWhich(options))) {
      // no built-in thing yet, or only a guess, and the data has not answered: wait for the
      // answer of that text, then work on its first chip
      clearTimeout(askTimer);
      askTimer = null;
      const mine = ++searchSeq;
      await runSearch(text, mine);
      // the text may have moved on while the answer was on its way: then
      // nothing is added, and never something for an older text
      if (searchSeq !== mine || input.value.trim() !== text) return;
      options = shownOptions || [];
    }
    const first = options[0];
    if (!first) return;
    const question = askWhich(options);
    if (question) {
      // Enter never adds a guess: the question stands in the status line the
      // reader hears, and the focus goes to the first chip, as ArrowDown does
      say(question, true);
      const chips = [...items.querySelectorAll('.dock-chip')];
      if (chips.length) {
        dockAt = 0;
        chips[0].focus();
        chips[0].scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
      return;
    }
    addChip(chipSource(first));
  }

  // --- the adding -------------------------------------------------------------

  // The one way the dock adds: with a system selected the new one is linked
  // to it, as before; else it stands on the internet, as every add. After the add the field
  // is empty again and holds the focus, so the next name can be typed.
  function addChip(source) {
    clearField();
    const selected = ctx.selectedId && ctx.selectedId();
    if (selected) ctx.dropOnTile(source, selected);
    else ctx.dropOnEmpty(source);
    // the add rendered the dock with the empty field; the focus comes back
    // to the field
    input.focus({ preventScroll: true });
  }

  // --- the chips ---------------------------------------------------------------

  // The icon path of a knowledge entry: its own, else its role's.
  function iconPathOf(knowledge, entry) {
    if (entry.icon) return entry.icon;
    const role = entry.role ? knowledge.get(entry.role) : null;
    return role ? role.icon : null;
  }

  // One chip of the dock: the icon of its kind (the box of a data product),
  // the label, and the number of CVEs of a data product in its title and its
  // accessible name ("Add Moodle (Moodle), 638 CVEs"). The click, the keys
  // and the drag all add the option's data, so a data product arrives with
  // its products.
  function optionChip(knowledge, option) {
    const data = option.data || {};
    const kind = data.kind || 'box';
    const entry = knowledge.get(kind);
    const last = isFreeOption(option);
    const label = option.label;
    const detail = option.detail || '';
    const chip = el('button', 'dock-chip');
    chip.type = 'button';
    chip.dataset.kind = kind;
    chip.dataset.focusKey = 'dock-' + option.value;
    chip.append(iconNode(kind, data.name || label, ctx.lineIcons, entry ? iconPathOf(knowledge, entry) : null));
    chip.append(el('span', 'dock-name', label));
    // what the chip says to a mouse and to a reader: a data product names
    // its CVEs, a built-in thing says "Add <name>", the last chip says what
    // it is
    let said;
    if (entry) said = 'Add ' + label;
    else if (last) said = label;
    else said = 'Add ' + label + (detail ? ', ' + detail : '');
    chip.title = entry || last ? label : said;
    chip.setAttribute('aria-label', said);
    const source = chipSource(option);
    chip.addEventListener('pointerdown', (ev) => ctx.startDrag(ev, source));
    // one handler for the adding: a mouse click and Enter or Space both land
    // here; a click right after a drop belongs to the drop
    chip.addEventListener('click', () => {
      if (ctx.justDropped && ctx.justDropped()) return;
      addChip(source);
    });
    return chip;
  }

  function render(state) {
    if (!tray) return;
    const knowledge = state.knowledge;
    if (!knowledge) return;
    const needle = input.value.trim();
    // typing shows the names next to the icons
    tray.classList.toggle('typing', !!needle);
    let buttons;
    if (needle) {
      // the chips on screen were built with what the knowledge was at that
      // moment; when the knowledge lands later (the page was still loading),
      // answer again from it, so the built-in things stand at once however
      // late it arrives
      if (shownText === needle && shownOptions && shownKnowledge !== knowledge) {
        shownKnowledge = knowledge;
        shownSettled = false;
        shownOptions = capOptions(immediate(needle));
        clearTimeout(askTimer);
        askTimer = null;
        const mine = ++searchSeq;
        askTimer = setTimeout(() => {
          askTimer = null;
          runSearch(needle, mine);
        }, 150);
      }
      // the chips of the typed text: what the search answers, in its order,
      // up to 40, the "without a product" one kept last
      const options =
        shownText === needle && shownOptions ? shownOptions : capOptions(immediate(needle));
      buttons = options.map((option) => optionChip(knowledge, option));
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
      const kinds = [...featured, ...rest].sort(ctx.dockSort());
      buttons = kinds.map((entry) =>
        optionChip(knowledge, {
          value: entry.id,
          label: entry.name,
          detail: '',
          data: { kind: entry.id, name: entry.name, products: null },
        })
      );
    }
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

// "What you run": the systems as one line each from 700 px, in fixed columns
// so every row lines up. The line carries the icon, the name with its
// reachability small under it, the counts as signs with numbers, the version
// field and a chevron; the whole left part opens the row. On phones the row is
// two lines. The Remove lives in the details, not in the row.
//
// The open rows are kept between renders, so an answer arriving does not shut
// what the reader has open. Focus keys let the page put the focus back.

import { el, svgEl, iconNode, sign, plural, countsOf } from './dom.js';
import { createCombobox } from './combobox.js';
import { INTERNET, changeKind, rename, setProducts, setTags, usersOf } from '../env/graph.js';
import { influence, reachOf } from '../env/brain.js';
import { kindName, productField, notLookedUp, reachText, versionField, chipGroup, helpNode, addGuard, removeButton, NOT_LOOKED_UP_TEXT } from './details.js';
import { askWhich } from './options.js';
import { isClean, CLEAN_TEXT } from './clean.js';
import { branchIcon, displayName as repoName, refField, stateLine, entryFor, headLines as repoHeadLines, bodyNodes as repoBodyNodes } from './repo.js';

// What the state of a system says, in words.
const STATE_WORDS = {
  waiting: 'Checking…',
  no_product: 'Which product is this?',
  unknown_product: 'NVD does not know this product',
  too_many: 'Too many CVEs at once',
  failed: 'The lookup failed',
};

function chevron() {
  const svg = svgEl('svg', {
    viewBox: '0 0 16 16',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 2,
    'aria-hidden': 'true',
  });
  svg.append(svgEl('path', { d: 'm3 6 5 5 5-5' }));
  return svg;
}

export function createSystems(ctx) {
  const $ = (id) => document.getElementById(id);
  const list = $('run-list');
  const open = new Set(); // system ids whose details are open
  let askFocus = null; // system id whose product question takes the focus

  // --- the add-a-system field --------------------------------------------

  const addCombo = createCombobox({
    input: $('add-q'),
    listbox: $('add-listbox'),
    search: (text) => ctx.searchProducts(text, { addFree: true }),
    pick: (option) => {
      ctx.addFromOption(option);
      $('add-q').value = '';
      addCombo.close();
    },
    minChars: 1,
    // Enter asks which product it is when the first answer is a guess
    ask: askWhich,
    announce: ctx.say,
  });

  // the tag filter of the list: every keystroke renders again
  const runQ = $('run-q');
  if (runQ) runQ.addEventListener('input', () => ctx.render());

  // --- the rows -----------------------------------------------------------

  // The signs of one system's counts, by priority, and the words a screen
  // reader gets. Five priority signs fit on one line.
  function countsNode(counts) {
    const box = el('div', 'sys-counts');
    const words = [];
    const add = (kind, n, word) => {
      if (!n) return;
      box.append(sign(kind, n));
      words.push(n + ' ' + word);
    };
    add('p1x', counts.p1plus, 'P1+');
    add('p1', counts.p1, 'P1');
    add('p2', counts.p2, 'P2');
    add('p3', counts.p3, 'P3');
    add('p4', counts.p4, 'P4');
    add('none', counts.unsure, 'to check by hand');
    box.setAttribute('aria-label', words.length ? words.join(', ') : 'no CVEs yet');
    // the box stays in the layout even when empty, so the column it sits in
    // keeps its place and every row lines up
    return box;
  }

  function dayRankOf(days) {
    return days === null || days === undefined ? Infinity : days;
  }

  function render(st) {
    const knowledge = st.knowledge;
    const byId = new Map(st.drawing.systems.map((s) => [s.id, s]));
    let real = st.drawing.systems.filter((s) => s.kind !== INTERNET);
    // the tag filter of the list: the reader's own tags and the kind's tags
    const needle = ((($('run-q') || {}).value || '').trim()).toLowerCase();
    if (needle && knowledge) {
      real = real.filter(
        (s) =>
          (s.tags || []).some((t) => t.toLowerCase().includes(needle)) ||
          (((knowledge.get(s.kind) || {}).tags || []).some((t) =>
            t.toLowerCase().includes(needle)
          ))
      );
    }
    // the systems in the order of their first CVE in inOrder (st.findings is
    // already sorted that way), so the most urgent system leads; then the ones
    // with CVEs to check by hand, then the ones the world list could be about;
    // the rest keep their name order at the end
    const firstIndex = new Map();
    let seq = 0;
    for (const row of st.findings) {
      if (!firstIndex.has(row.system)) firstIndex.set(row.system, seq++);
    }
    for (const row of st.unsure || []) {
      if (!firstIndex.has(row.system)) firstIndex.set(row.system, seq++);
    }
    const could = ctx.could();
    const place = new Map(could.rows.map((r, i) => [r.cve, i]));
    for (const [id, rows] of could.bySystem) {
      if (!firstIndex.has(id)) firstIndex.set(id, seq + place.get(rows[0].cve));
    }
    real.sort((a, b) => {
      const ra = firstIndex.has(a.id) ? firstIndex.get(a.id) : Infinity;
      const rb = firstIndex.has(b.id) ? firstIndex.get(b.id) : Infinity;
      if (ra !== rb) return ra - rb;
      return a.name.localeCompare(b.name);
    });

    // whether the internet reaches each system, judged once for all of them
    const reach = reachOf(st.drawing, knowledge);

    const items = real.map((system) => row(st, knowledge, byId, system, reach));
    if (needle && !real.length) {
      const note = el('li', 'sys-none', 'No system carries that tag.');
      list.replaceChildren(note);
      return;
    }
    list.replaceChildren(...items);
    if (askFocus) {
      const target = list.querySelector('[data-focus-key="askfield-' + askFocus + '"]');
      askFocus = null;
      if (target) target.focus({ preventScroll: true });
    }
  }

  function row(st, knowledge, byId, system, reach) {
    const item = el('li', 'sys');
    item.dataset.id = system.id;
    const info = st.systemInfo.get(system.id) || { state: 'waiting', products: [] };
    const counts = countsOf(st, system.id);
    const r = reach.get(system.id);

    const rowLine = el('div', 'sys-row');

    // the openable left part: icon, name and reachability
    const isOpen = open.has(system.id);
    const openBtn = el('button', 'sys-open');
    openBtn.type = 'button';
    openBtn.setAttribute('aria-expanded', String(isOpen));
    openBtn.setAttribute('aria-controls', 'det-' + system.id);
    openBtn.dataset.focusKey = 'open-' + system.id;
    // a repo system wears the branch sign and the name a person reads
    openBtn.append(
      system.repo ? branchIcon() : iconNode(system.kind, system.name, ctx.lineIcons)
    );
    const nameWrap = el('span', 'sys-name-wrap');
    nameWrap.append(el('span', 'sys-name', system.repo ? repoName(st, system) : system.name));
    nameWrap.append(el('span', 'sys-reach', reachText(r, byId)));
    // the reader's own tags, small under the name
    const ownTags = system.tags || [];
    if (ownTags.length) {
      const tagRow = el('span', 'sys-tags-row');
      for (const tag of ownTags) tagRow.append(el('span', 'tag-chip small', tag));
      nameWrap.append(tagRow);
    }
    openBtn.append(nameWrap);
    openBtn.addEventListener('click', () => {
      if (open.has(system.id)) open.delete(system.id);
      else open.add(system.id);
      ctx.render();
    });
    rowLine.append(openBtn);

    // the counts as signs with numbers
    rowLine.append(countsNode(counts));

    // the version field, the same one the card carries; a repo system carries
    // its tag field in its place ("Tag or commit", placeholder "latest")
    // a system without a product has no version to look up yet: its question
    // stands under the row
    const asks = info.state === 'no_product' && !notLookedUp(knowledge, system);
    rowLine.append(
      system.repo
        ? refField(ctx, st, system)
        : asks
          ? el('span', 'sys-ver')
          : versionField(ctx, st, system)
    );

    // the chevron, an indicator of the open state
    const chev = el('span', 'sys-chev');
    chev.append(chevron());
    rowLine.append(chev);

    item.append(rowLine);

    // the state in words, under the row
    const state = el('p', 'sys-state');
    fillState(st, knowledge, system, info, counts, state);
    if (state.childNodes.length) item.append(state);

    // the details, when open
    if (isOpen) item.append(detail(st, knowledge, system, info, reach, byId));
    return item;
  }

  function fillState(st, knowledge, system, info, counts, node) {
    // a repo system speaks in the words of clean.js; its own data gave no answer is said and
    // asked again with "Try again", as for the other systems
    if (system.repo) {
      // the entry of the drawing's own repo, so the row tells the one story
      // of the list of the repos
      node.textContent = stateLine(info, counts, entryFor(st, system));
      if (info.state === 'failed') {
        const retry = el('button', 'link', 'Try again');
        retry.type = 'button';
        retry.dataset.focusKey = 'retry-' + system.id;
        retry.addEventListener('click', () => ctx.store.retry(system.id));
        node.append(' ', retry);
      }
      return;
    }
    const state = info.state;
    const could = (ctx.could().bySystem.get(system.id) || []).length;
    // a product the library cannot look up: say so, do not ask, in the one
    // text the card carries too
    if (state === 'no_product' && notLookedUp(knowledge, system)) {
      node.textContent = NOT_LOOKED_UP_TEXT;
      return;
    }
    if (state === 'ok') {
      if (!system.version) {
        const n = counts.total + counts.unsure;
        node.textContent = n
          ? 'Add the version: ' + plural(n, 'CVE') + ' depend' + (n === 1 ? 's' : '') + ' on it'
          : 'Add the version';
        return;
      }
      // the version the data does not recognise: nothing can be said, so
      // never a clean look, and the example and where to find it are shown
      if (info.version_form === 'unknown') {
        let text = 'This version does not look like the ones in the data.';
        if (info.version_example) text += ' Example: ' + info.version_example;
        if (info.version_where) text += ' (' + info.version_where + ')';
        node.textContent = text;
        return;
      }
      // the one meaning of clean (site/env-page/clean.js): the products looked
      // up, the version understood, nothing affected and nothing to check by
      // hand. Then the text is "No known CVE", the tick's text. A system whose
      // CVEs are all "check by hand" says the number, it does not look clean.
      if (!counts.total) {
        if (counts.unsure) {
          node.textContent = plural(counts.unsure, 'CVE') + ' to check by hand';
          return;
        }
        node.textContent = isClean(info, counts)
          ? CLEAN_TEXT
          : info.not_affected
            ? plural(info.not_affected, 'CVE') + (info.not_affected === 1 ? ' does not affect' : ' do not affect') + ' this version'
            : 'No CVEs found for this version';
        return;
      }
      return; // the signs in the row say it
    }
    if (state === 'no_product' || state === 'unknown_product') {
      // the question: opens the details and puts the cursor in the field
      const ask = el('button', 'link', STATE_WORDS[state]);
      ask.type = 'button';
      ask.dataset.focusKey = 'ask-' + system.id;
      ask.addEventListener('click', () => {
        open.add(system.id);
        askFocus = system.id;
        ctx.render();
      });
      node.append(ask);
      if (could) node.append(document.createTextNode(' ' + plural(could, 'CVE') + ' to fix first could be yours.'));
      if (state === 'unknown_product' && info.unknown_products && info.unknown_products.length) {
        node.append(document.createTextNode(' (' + info.unknown_products.join(', ') + ')'));
      }
      return;
    }
    node.textContent = STATE_WORDS[state] || '';
    if (state === 'too_many' || state === 'failed') {
      const retry = el('button', 'link', 'Retry');
      retry.type = 'button';
      retry.dataset.focusKey = 'retry-' + system.id;
      retry.addEventListener('click', () => ctx.store.retry(system.id));
      node.append(' ', retry);
    }
  }

  // --- the details ---------------------------------------------------------

  function detail(st, knowledge, system, info, reach, byId) {
    const box = el('div', 'sys-detail');
    box.id = 'det-' + system.id;

    // Uses and Used by, as chips with a remove; the select to add one sits
    // with "Uses", because that is the direction a new connection goes
    box.append(chipGroup(ctx, st, system, 'Uses', system.uses, true));
    const users = usersOf(st.drawing, system.id);
    box.append(chipGroup(ctx, st, system, 'Used by', users.map((s) => s.id), false));

    // kind, name, NVD product, reachability; a repo has no product, so its
    // repo block (address, check, tag, first update, buttons) stands instead
    const facts = el('dl', 'sys-facts');
    facts.append(kindFact(st, knowledge, system));
    if (!system.repo) facts.append(nameFact(st, knowledge, system)); // a repo keeps its own name
    if (!system.repo) facts.append(productFact(st, knowledge, system, info));
    const reachRow = el('div');
    reachRow.append(el('dt', null, 'Reachable from the internet'));
    const reachDd = el('dd');
    const r = reach.get(system.id);
    if (r) {
      reachDd.textContent = r.exposed
        ? 'Yes, ' + (r.via && byId.get(r.via) ? 'through ' + byId.get(r.via).name : 'the internet reaches it directly')
        : 'No, ' + r.text;
    } else {
      reachDd.textContent = 'Unknown until the knowledge is loaded';
    }
    reachRow.append(reachDd);
    facts.append(reachRow);
    box.append(facts);

    // the same facts the card carries: the address, when the check ran or why
    // it did not, the tag, the first update and the check and remove buttons
    if (system.repo) {
      box.append(...repoHeadLines(ctx, st, system));
      box.append(...repoBodyNodes(ctx, st, system, { key: 'det-' }));
    }

    // the reader's own tags: saved in the file, never sent anywhere
    box.append(tagsNode(ctx, system));

    // what would help, and the influence, for an open system only. Both ask
    // the brain about the raw findings (with the facts), not the judged ones.
    if (knowledge) {
      const help = helpNode(ctx, st, knowledge, system, (offer, name) => addGuard(ctx, offer, name, system));
      if (help) box.append(help);
      const inf = influence(st.drawing, system.id, st.rawFindings, knowledge);
      const parts = [];
      // the verb follows the number, as in the effect line
      if (inf.lowered) parts.push(plural(inf.lowered, 'CVE') + (inf.lowered === 1 ? ' drops' : ' drop') + ' a priority');
      if (inf.raised) parts.push(plural(inf.raised, 'CVE') + (inf.raised === 1 ? ' rises' : ' rise') + ' a priority');
      if (inf.later) parts.push(plural(inf.later, 'CVE') + ' can wait longer');
      if (inf.sooner) parts.push(plural(inf.sooner, 'CVE') + (inf.sooner === 1 ? ' is' : ' are') + ' more urgent');
      if (inf.moved) parts.push(plural(inf.moved, 'CVE') + (inf.moved === 1 ? ' changes' : ' change') + ' order');
      if (parts.length) {
        box.append(
          el('p', 'sys-influence', 'Because of ' + system.name + ', ' + parts.join(', ') + '.')
        );
      }
    }

    // a repo carries its own Remove in its body; the others take it here
    if (!system.repo) {
      box.append(
        removeButton(ctx, st, knowledge, system, {
          class: 'sys-remove-big',
          onRemoved: (id) => open.delete(id),
        })
      );
    }
    return box;
  }

  function kindFact(st, knowledge, system) {
    const row = el('div');
    row.append(el('dt', null, 'Kind'));
    const dd = el('dd');
    const select = el('select');
    select.dataset.focusKey = 'kind-' + system.id;
    select.setAttribute('aria-label', 'Kind of ' + system.name);
    if (knowledge) {
      const kinds = knowledge
        .kinds()
        .map((id) => ({ id, name: kindName(knowledge, id) }))
        .sort((a, b) => a.name.localeCompare(b.name));
      for (const kind of kinds) {
        const option = el('option', null, kind.name);
        option.value = kind.id;
        if (kind.id === system.kind) option.selected = true;
        select.append(option);
      }
    }
    select.addEventListener('change', () => {
      const kind = select.value;
      ctx.setDrawing(
        (drawing) => {
          let next = changeKind(drawing, system.id, kind);
          const entry = knowledge && knowledge.get(kind);
          // a known product brings its own NVD names with it
          if (entry && entry.cpe && entry.cpe.length) next = setProducts(next, system.id, null);
          return next;
        },
        system.name + ' is now ' + kindName(knowledge, kind)
      );
    });
    dd.append(select);
    row.append(dd);
    return row;
  }

  function nameFact(st, knowledge, system) {
    const row = el('div');
    row.append(el('dt', null, 'Name'));
    const dd = el('dd');
    const input = el('input', 'sys-name-input');
    input.type = 'text';
    input.value = system.name;
    input.dataset.focusKey = 'name-' + system.id;
    input.setAttribute('aria-label', 'Name of this system');
    input.addEventListener('change', () => {
      const value = input.value.trim();
      if (!value || value === system.name) return;
      ctx.setDrawing((drawing) => rename(drawing, system.id, value), 'name changed');
    });
    dd.append(input);
    row.append(dd);
    return row;
  }

  function productFact(st, knowledge, system, info) {
    const row = el('div');
    row.append(el('dt', null, 'NVD product'));
    const dd = el('dd');
    const asks = info.state === 'no_product' || info.state === 'unknown_product';
    if (notLookedUp(knowledge, system)) {
      dd.textContent = NOT_LOOKED_UP_TEXT;
    } else if (!asks && info.products && info.products.length) {
      dd.textContent = info.products.join(', ');
    } else if (asks) {
      dd.append(productField(ctx, system));
    } else {
      dd.textContent = 'None known';
    }
    row.append(dd);
    return row;
  }

  // The reader's own tags of one system: chips with a remove, and a field to
  // add one. At most 8, each up to 24 characters, saved in the file, never
  // sent anywhere, and no influence on the priority.
  function tagsNode(ctx, system) {
    const box = el('div', 'sys-tags');
    box.append(el('span', 'sys-tags-label', 'Your tags'));
    const tags = system.tags || [];
    for (const tag of tags) {
      const chip = el('span', 'tag-chip');
      chip.append(document.createTextNode(tag));
      const rm = el('button', 'tag-x', '×');
      rm.type = 'button';
      rm.setAttribute('aria-label', 'Remove the tag ' + tag + ' from ' + system.name);
      rm.addEventListener('click', () => {
        ctx.setDrawing(
          (drawing) => setTags(drawing, system.id, tags.filter((t) => t !== tag)),
          'the tag ' + tag + ' was removed'
        );
      });
      chip.append(rm);
      box.append(chip);
    }
    const input = el('input', 'tag-input');
    input.type = 'text';
    input.maxLength = 24;
    input.placeholder = tags.length >= 8 ? 'No more tags' : 'Add a tag';
    input.setAttribute('aria-label', 'Add a tag to ' + system.name);
    input.disabled = tags.length >= 8;
    const add = () => {
      const value = input.value.trim();
      input.value = '';
      if (!value || tags.length >= 8) return;
      if (tags.some((t) => t.toLowerCase() === value.toLowerCase())) return;
      ctx.setDrawing(
        (drawing) => setTags(drawing, system.id, [...tags, value]),
        'the tag ' + value + ' was added'
      );
    };
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        add();
      }
    });
    input.addEventListener('change', add);
    box.append(input);
    return box;
  }

  return { render };
}
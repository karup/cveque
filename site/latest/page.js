// The first page: the headline with its period, the field, the picture of
// every new CVE and the ranked list on the right. The numbers and the words
// come from site/latest/model.js; this file puts them on the page and listens
// to it. Data reaches the page through the api client only, and as text: no
// markup strings, no inline handlers.

import { extractCves } from '../logic.js';
import { createPlot } from './plot.js';
import { rowIconNode, SVG_NS } from '../env-page/dom.js';
import { logoForName } from '../env-page/icons.js';
import {
  PERIODS,
  PERIOD_WORDS,
  headlineFew,
  latestHash,
  legendEntries,
  rowModel,
  emptyText,
  placeItems,
  unseenCount,
  depsSplit,
  tabName,
  defaultPeriod,
} from './model.js';

const $ = (id) => document.getElementById(id);

/**
 * startLatestPage({api, env, search, onRunThis, onChoose, onGoList, onError,
 * onSuccess, onSay}) starts the page. route({view, layout, period}) is called
 * by the router on every hash change; it loads the period when it changes and
 * renders the view. env is the environment page, for the product logos, the
 * line icons; search(text) gives the suggestions of the field. The returned
 * object carries reload() for the Retry of the error banner.
 */
export function startLatestPage({ api, env, search, onRunThis, onChoose, onGoList, onRunLayout, onError, onSuccess, onSay }) {
  let data = null;
  let period = 'week';
  let layoutId = 'rank';
  let place = null; // the pressed place: {line, cell}, or null
  let shown = 8;
  let hot = null;
  let loading = false;
  let token = 0; // the answer of an old period never lands on a new one
  let started = false;
  let suggestions = [];
  let active = -1;
  let suggestTimer = 0;
  let suggestPromise = null;
  let hotEls = new Map(); // cve -> the marks and paths of its row

  const plot = createPlot($('latest-c'), $('latest-labels'));
  const rowByCve = new Map();

  function mount() {
    if (started) return;
    started = true;
    plot.mount();
    fit();
    window.addEventListener('resize', () => {
      fit();
      // the curves of the flow are drawn where the boxes were, so the view is
      // rebuilt when the window changes
      if (layoutId !== 'rank' && data) renderLayoutView();
    });
    $('latest-form').addEventListener('submit', (event) => {
      event.preventDefault();
      submitField();
    });
    // the field suggests while typing, like the environment view does
    $('latest-q').addEventListener('input', () => {
      showNote('');
      clearTimeout(suggestTimer);
      suggestTimer = window.setTimeout(runSuggest, 250);
    });
    $('latest-q').addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        if (!suggestions.length) return;
        event.preventDefault();
        active =
          event.key === 'ArrowDown'
            ? (active + 1) % suggestions.length
            : active <= 0
              ? suggestions.length - 1
              : active - 1;
        renderSuggest();
      } else if (event.key === 'Escape') {
        hideSuggest();
      }
    });
    $('latest-q').addEventListener('blur', () => {
      window.setTimeout(() => hideSuggest(), 150);
    });
    // the picture answers the pointer: the row under the dot gets marked
    const canvas = $('latest-c');
    canvas.addEventListener('pointermove', (event) => {
      const box = canvas.getBoundingClientRect();
      const cve = plot.hit(event.clientX - box.left, event.clientY - box.top);
      setHot(cve);
    });
    canvas.addEventListener('pointerleave', () => setHot(null));
  }

  // the canvas fills its box, which the CSS sizes
  function fit() {
    const box = $('latest-plot-box');
    if (!box) return;
    const r = box.getBoundingClientRect();
    plot.sizeTo(Math.max(50, r.width), Math.max(50, r.height));
  }

  async function load(next) {
    const mine = ++token;
    period = next;
    loading = true;
    render();
    let answer = null;
    let err = null;
    try {
      answer = await api.getOverview(next);
    } catch (e) {
      err = e;
    }
    if (mine !== token) return; // a newer period asked already
    loading = false;
    if (err) {
      data = null;
      render();
      if (onError) {
        onError(
          err.code === 'no_data'
            ? 'No snapshot loaded yet. The first download is still running.'
            : err.message || 'The latest CVEs could not be loaded.',
          () => reload()
        );
      }
      return;
    }
    data = answer;
    shown = 8;
    render();
    if (onSuccess) onSuccess();
    if (onSay) {
      onSay(
        (data.total || 0).toLocaleString('en-US') + ' new CVEs ' +
          (PERIOD_WORDS[data.period] || PERIOD_WORDS[period]) + '. ' +
          headlineFew(data.first_total)
      );
    }
  }

  function reload() {
    return load(period);
  }

  function route(r) {
    mount();
    if (r.view !== 'latest') return;
    layoutId = r.layout || 'rank';
    // the ranked view starts on the week, the layouts on the year, until
    // someone chooses a period; the hash carries it once it was chosen
    const want = r.period || defaultPeriod(layoutId);
    if (want !== period) load(want);
    else if (!data && !loading) load(period);
    render();
  }

  // --- the field ------------------------------------------------------------

  // The suggestions of the field, the same search as in the environment view.
  function hideSuggest() {
    suggestions = [];
    active = -1;
    const box = $('latest-listbox');
    const input = $('latest-q');
    box.replaceChildren();
    box.hidden = true;
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  }

  function renderSuggest() {
    const box = $('latest-listbox');
    const input = $('latest-q');
    box.replaceChildren();
    suggestions.forEach((option, i) => {
      const li = document.createElement('li');
      li.setAttribute('role', 'option');
      li.id = 'latest-opt-' + i;
      li.setAttribute('aria-selected', String(i === active));
      li.append(document.createTextNode(option.label));
      if (option.detail) {
        const detail = document.createElement('span');
        detail.className = 'detail';
        detail.textContent = option.detail;
        li.append(detail);
      }
      li.addEventListener('pointerdown', (ev) => {
        ev.preventDefault();
        chooseSuggestion(i);
      });
      box.append(li);
    });
    box.hidden = !suggestions.length;
    input.setAttribute('aria-expanded', String(suggestions.length > 0));
    if (active >= 0 && suggestions[active]) {
      input.setAttribute('aria-activedescendant', 'latest-opt-' + active);
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  }

  function runSuggest() {
    const text = $('latest-q').value.trim();
    if (!text || extractCves(text).length || !search) {
      hideSuggest();
      return Promise.resolve();
    }
    suggestPromise = search(text)
      .then((found) => {
        // typed on while it was in flight: this answer is not for this text
        if (text !== $('latest-q').value.trim()) return;
        suggestions = found || [];
        active = -1;
        renderSuggest();
        // nothing found says so, while typing as much as on the Enter
        if (!suggestions.length) showNote('Nothing found for ' + text + '.');
        else showNote('');
      })
      .catch(() => hideSuggest());
    return suggestPromise;
  }

  function chooseSuggestion(i) {
    const option = suggestions[i];
    hideSuggest();
    showNote('');
    $('latest-q').value = '';
    if (option && onChoose) onChoose(option);
  }

  function showNote(text) {
    const note = $('latest-note');
    note.textContent = text || '';
    note.hidden = !text;
  }

  // The field: a suggestion (chosen or the first one) joins the environment;
  // CVE IDs go to the list; a text that finds nothing says so.
  async function submitField() {
    if (suggestPromise) await suggestPromise;
    const text = $('latest-q').value;
    const trimmed = text.trim();
    if (active >= 0 && suggestions[active]) {
      chooseSuggestion(active);
      return;
    }
    const ids = extractCves(text);
    if (ids.length > 0) {
      hideSuggest();
      if (onGoList) onGoList(text);
      return;
    }
    if (trimmed && suggestions.length > 0) {
      chooseSuggestion(0);
      return;
    }
    if (trimmed) {
      showNote('Nothing found for ' + trimmed + '.');
      if (onSay) onSay('Nothing found for ' + trimmed + '.');
      return;
    }
    $('latest-q').focus();
  }

  // --- the rows ---------------------------------------------------------------

  // the raw rows of the answer, in order; rowModel turns one into words when
  // the list is built, so the filter and the list never map twice
  function rowsOf(d) {
    return d && d.first ? d.first : [];
  }

  function setHot(cve) {
    hot = cve || null;
    plot.setHot(hot);
    for (const [key, row] of rowByCve) {
      row.classList.toggle('hot', key === hot);
    }
    // the marks and the paths answer the row, and the row answers them
    for (const [key, els] of hotEls) {
      for (const el of els) el.classList.toggle('on', key === hot);
    }
  }

  // The icon of a row: the one function of the page, over the environment
  // data's products and the line icons of the knowledge.
  function iconSources() {
    const st = env ? env.store.state : null;
    return {
      logoFor: (name) => logoForName(st && st.environment ? st.environment.products : null, name),
      lineIcons: env ? env.ctx.lineIcons : null,
    };
  }

  function rowNode(model, t) {
    const details = document.createElement('details');
    details.className = 'lt-row';
    details.dataset.cve = model.cve;
    const summary = document.createElement('summary');
    const box = rowIconNode(model.name, model.kind, iconSources());
    const mid = document.createElement('span');
    mid.className = 'lt-mid';
    const nm = document.createElement('div');
    nm.className = 'lt-nm';
    const tag = document.createElement('span');
    tag.className = 'lt-tag lt-tag-' + (model.priority === 'P1+' ? 'p1x' : 'p1');
    tag.append(document.createTextNode(model.priority));
    nm.append(document.createTextNode(model.name));
    nm.append(tag);
    nm.append(document.createElement('small'));
    nm.lastChild.textContent = model.cve;
    const doLine = document.createElement('div');
    doLine.className = 'lt-do';
    // `can` null shows nothing in its place
    if (model.doText) doLine.textContent = model.doText;
    mid.append(nm, doLine);
    const pc = document.createElement('span');
    pc.className = 'lt-pc';
    pc.append(document.createTextNode(model.pctText));
    const likely = document.createElement('small');
    likely.textContent = 'likely';
    pc.append(likely);
    summary.append(box, mid, pc);
    summary.addEventListener('pointerenter', () => setHot(model.cve));
    summary.addEventListener('pointerleave', () => setHot(null));
    summary.addEventListener('focusin', () => setHot(model.cve));
    summary.addEventListener('focusout', () => setHot(null));

    const more = document.createElement('div');
    more.className = 'lt-more';
    const p1 = document.createElement('p');
    const strong = document.createElement('strong');
    strong.textContent = model.cve + '. ';
    p1.append(strong, document.createTextNode(model.descText));
    const p2 = document.createElement('p');
    const why = document.createElement('strong');
    why.textContent = 'Why here: ';
    p2.append(why, document.createTextNode(model.whyText));
    const p3 = document.createElement('p');
    const way = document.createElement('strong');
    way.textContent = 'The way in: ';
    p3.append(way, document.createTextNode(model.wayText + '.'));
    more.append(p1, p2, p3);
    if (model.isLib) {
      const p4 = document.createElement('p');
      const where = document.createElement('strong');
      where.textContent = 'Where it sits: ';
      const pk = model.packagesText ? ' It is published as ' + model.packagesText + '.' : '';
      p4.append(
        where,
        document.createTextNode(
          'inside an application. It is a ' + model.kindText + '.' + pk +
          ' The CVE cannot say which of your applications use it, so we count it as reachable as the application itself until you tell us.'
        )
      );
      more.append(p4);
    }
    const acts = document.createElement('div');
    acts.className = 'lt-acts';
    const run = document.createElement('button');
    run.type = 'button';
    run.className = 'btn main';
    run.textContent = 'I run this';
    run.addEventListener('click', () => {
      if (onRunThis) onRunThis(t);
    });
    const nvd = document.createElement('a');
    nvd.className = 'btn';
    nvd.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(model.cve);
    nvd.target = '_blank';
    nvd.rel = 'noopener';
    nvd.textContent = 'See it at NVD';
    acts.append(run, nvd);
    more.append(acts);
    details.append(summary, more);
    return details;
  }

  // --- the render -------------------------------------------------------------

  function renderHeadline() {
    const h1 = $('latest-h1');
    if (!data) {
      // the question stays until the answer lands: nothing jumps
      h1.textContent = 'Which CVEs should you fix first?';
      return;
    }
    h1.replaceChildren();
    const total = document.createElement('span');
    total.className = 'lt-total';
    total.textContent = (data.total || 0).toLocaleString('en-US');
    h1.append(total, document.createTextNode(' new CVEs '));
    const when = document.createElement('span');
    when.className = 'lt-when';
    const select = document.createElement('select');
    select.id = 'latest-when';
    select.setAttribute('aria-label', 'Period');
    for (const p of PERIODS) {
      const option = document.createElement('option');
      option.value = p;
      option.textContent = PERIOD_WORDS[p];
      if (p === (data.period || period)) option.selected = true;
      select.append(option);
    }
    select.addEventListener('change', () => {
      // the period lives in the hash, so Back works; the view stays where it is
      window.location.hash = latestHash(layoutId, select.value);
    });
    when.append(select);
    h1.append(when, document.createElement('br'), document.createElement('em'));
    h1.lastChild.textContent = headlineFew(data.first_total);
  }

  function renderKey() {
    const key = $('latest-key');
    key.replaceChildren();
    if (!data) return;
    for (const entry of legendEntries(data.counts, data.unscored)) {
      const item = document.createElement('span');
      const mark = document.createElement('i');
      mark.className = 'lt-mark' + (entry.shape === 'diamond' ? ' d' : '');
      mark.style.setProperty('--k', 'var(' + entry.var + ')');
      item.append(mark);
      const b = document.createElement('b');
      b.textContent = entry.count.toLocaleString('en-US');
      item.append(b);
      item.append(document.createTextNode(' ' + entry.name));
      key.append(item);
    }
  }

  function renderList() {
    const head = $('latest-count');
    const clear = $('latest-clear');
    const rows = $('latest-rows');
    rowByCve.clear();
    rows.replaceChildren();
    const all = rowsOf(data);
    const layout = currentLayout();
    const cell =
      place && layout && layout.rows[place.line] ? layout.rows[place.line][place.cell] : null;
    const filtered = cell ? placeItems(layout, all, cell) : all;
    head.textContent = data ? String(filtered.length) : '';
    clear.hidden = !cell;
    clear.textContent = 'Show all places';
    if (!data) return;
    for (const t of filtered.slice(0, shown)) {
      const model = rowModel(t);
      const node = rowNode(model, t);
      rowByCve.set(model.cve, node);
      rows.append(node);
    }
    if (shown < filtered.length) {
      const rest = document.createElement('p');
      rest.className = 'lt-rest';
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Show all ' + filtered.length.toLocaleString('en-US');
      button.addEventListener('click', () => {
        shown = 1e6;
        renderList();
      });
      rest.append(button);
      rows.append(rest);
    }
    if (!filtered.length) {
      const quiet = document.createElement('p');
      quiet.className = 'lt-rest';
      quiet.textContent = emptyText(cell ? cell.name : '');
      rows.append(quiet);
    }
    $('latest-list-title').textContent = cell ? cell.name : 'Fix first';
  }

  // --- the layouts: the tabs, the tiers of places and the flow of a library ---

  function currentLayouts() {
    const st = env ? env.store.state : null;
    const list = st && st.environment ? st.environment.layouts : null;
    return Array.isArray(list) ? list : [];
  }

  function currentLayout() {
    return currentLayouts().find((l) => l.id === layoutId) || null;
  }

  function renderLens() {
    const box = $('latest-lens');
    const have = currentLayouts().map((l) => l.id);
    const ids = ['rank', 'saas', 'app', 'deps', 'office', 'way'].filter(
      (id) => id === 'rank' || id === 'deps' || have.includes(id)
    );
    box.replaceChildren();
    for (const id of ids) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = tabName(id, currentLayouts());
      button.setAttribute('aria-pressed', String(id === layoutId));
      button.addEventListener('click', () => {
        place = null;
        shown = 8;
        // a view opens on its own default period: the week for Ranked, the
        // year for the layouts, until someone chooses
        const target = '#latest/' + id + '/' + defaultPeriod(id);
        if (window.location.hash === target) render();
        else window.location.hash = target;
      });
      box.append(button);
    }
  }

  function renderLayoutView() {
    hotEls = new Map();
    const plotSec = document.querySelector('.latest-plot');
    const box = $('latest-layout');
    const ranked = layoutId === 'rank';
    if (plotSec) plotSec.hidden = !ranked;
    if (ranked || !data) {
      box.hidden = true;
      return;
    }
    const layout = currentLayout();
    if (!layout && layoutId !== 'deps') {
      // a layout the answer does not hold: the ranked view stands in
      box.hidden = true;
      if (plotSec) plotSec.hidden = false;
      return;
    }
    box.hidden = false;
    box.replaceChildren();
    if (layoutId === 'deps') buildFlow(box);
    else buildTiers(box, layout);
  }

  // One mark of a place or a flow: decoration only, that answers the pointer
  // with its row. P1+ is a diamond, P1 a circle: the two never differ by
  // colour alone.
  function markNode(t) {
    const model = rowModel(t);
    const mark = document.createElement('i');
    mark.className = 'lt-dia' + (model.priority === 'P1' ? ' round' : '');
    mark.style.setProperty('--k', t.priority === 'P1+' ? 'var(--p1x)' : 'var(--p1)');
    mark.dataset.cve = model.cve;
    if (!hotEls.has(model.cve)) hotEls.set(model.cve, []);
    hotEls.get(model.cve).push(mark);
    mark.addEventListener('pointerenter', () => setHot(model.cve));
    mark.addEventListener('pointerleave', () => setHot(null));
    return mark;
  }

  function buildTiers(box, layout) {
    const rows = rowsOf(data);
    if (layout.top) {
      const from = document.createElement('div');
      from.className = 'lt-from';
      from.textContent = layout.top;
      box.append(from);
    }
    layout.rows.forEach((line, li) => {
      const tier = document.createElement('div');
      tier.className = 'lt-tier';
      tier.style.gridTemplateColumns = line
        .map((cell) => 'minmax(0,' + ((cell.size || 1) + 0.6) + 'fr)')
        .join(' ');
      line.forEach((cell, ci) => {
        const items = placeItems(layout, rows, cell);
        const seen = items.filter((t) => t.kev_added).length;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'lt-place' + (items.length ? '' : ' none');
        button.setAttribute('aria-pressed', String(!!place && place.line === li && place.cell === ci));
        button.setAttribute(
          'aria-label',
          cell.name + ', ' + items.length + ' to fix first, ' + seen + ' seen in attacks'
        );
        const ph = document.createElement('span');
        ph.className = 'lt-ph';
        ph.append(document.createTextNode(cell.name));
        const count = document.createElement('b');
        count.textContent = String(items.length);
        ph.append(count);
        const marks = document.createElement('span');
        marks.className = 'lt-marks';
        for (const t of items) marks.append(markNode(t));
        button.append(ph, marks);
        button.addEventListener('click', () => {
          place = place && place.line === li && place.cell === ci ? null : { line: li, cell: ci };
          shown = 8;
          render();
        });
        tier.append(button);
      });
      box.append(tier);
    });
    box.append(layoutFoot(layout, rows));
  }

  // The foot of a layout: what the diamonds mean, what is not shown counted
  // in words, and the button that runs the layout in the environment.
  function layoutFoot(layout, rows) {
    const foot = document.createElement('div');
    foot.className = 'layout-foot';
    const lg = document.createElement('span');
    lg.className = 'lg';
    for (const entry of [
      ['P1+', 'seen in attacks', true],
      ['P1', 'severe and likely', false],
    ]) {
      const s = document.createElement('span');
      const m = document.createElement('i');
      m.className = 'lt-dia' + (entry[2] ? '' : ' round');
      m.style.setProperty('--k', entry[0] === 'P1+' ? 'var(--p1x)' : 'var(--p1)');
      s.append(m, document.createTextNode(' ' + entry[0] + ' ' + entry[1]));
      lg.append(s);
    }
    foot.append(lg);
    const out = unseenCount(layout, rows);
    if (out > 0) {
      foot.append(document.createTextNode(out.toLocaleString('en-US') + ' more are in things not shown here.'));
    }
    if (layout.use) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = layout.use;
      button.addEventListener('click', () => {
        if (onRunLayout) onRunLayout(layout, rowsOf(data));
      });
      foot.append(button);
    }
    return foot;
  }

  // The Dependencies view: a flaw, its package, your app, with a curve for
  // every way, and the libraries that cannot be placed counted in words.
  function buildFlow(box) {
    const rows = rowsOf(data);
    const split = depsSplit(rows);
    const flow = document.createElement('div');
    flow.className = 'lt-flow';
    const svg = document.createElementNS(SVG_NS, 'svg');
    const left = document.createElement('div');
    left.className = 'lt-fl';
    const h3a = document.createElement('h3');
    h3a.textContent = 'Flaw in';
    left.append(h3a);
    const mid = document.createElement('div');
    mid.className = 'lt-fm';
    const h3b = document.createElement('h3');
    h3b.textContent = 'Package';
    mid.append(h3b);
    const app = document.createElement('div');
    app.className = 'lt-fa';
    app.textContent = 'Your app';
    const pairs = [];
    for (const t of split.shown) {
      const model = rowModel(t);
      const fi = document.createElement('div');
      fi.className = 'lt-fi';
      const name = document.createElement('span');
      name.textContent = model.name;
      fi.append(markNode(t), name);
      left.append(fi);
      for (const p of (t.packages || []).slice(0, 2)) {
        const fp = document.createElement('div');
        fp.className = 'lt-fp';
        const span = document.createElement('span');
        span.textContent = String(p.name || '')
          .replace(/^github\.com\//, '')
          .replace(/^.*:/, '');
        const small = document.createElement('small');
        small.textContent = p.ecosystem || '';
        fp.append(span, small);
        mid.append(fp);
        pairs.push({ a: fi, e: fp, model });
      }
    }
    flow.append(svg, left, mid, app);
    box.append(flow);
    // the curves, once the boxes have their places
    const o = flow.getBoundingClientRect();
    const ar = app.getBoundingClientRect();
    svg.setAttribute('viewBox', '0 0 ' + o.width + ' ' + o.height);
    for (const pair of pairs) {
      const a = pair.a.getBoundingClientRect();
      const e = pair.e.getBoundingClientRect();
      const color = pair.model.priority === 'P1+' ? 'var(--p1x)' : 'var(--p1)';
      const curve = (x1, y1, x2, y2) => {
        const path = document.createElementNS(SVG_NS, 'path');
        const m = (x1 + x2) / 2;
        path.setAttribute(
          'd',
          'M' + (x1 - o.x) + ' ' + (y1 - o.y) +
            'C' + (m - o.x) + ' ' + (y1 - o.y) + ' ' +
            (m - o.x) + ' ' + (y2 - o.y) + ' ' +
            (x2 - o.x) + ' ' + (y2 - o.y)
        );
        path.style.stroke = color;
        path.dataset.cve = pair.model.cve;
        if (!hotEls.has(pair.model.cve)) hotEls.set(pair.model.cve, []);
        hotEls.get(pair.model.cve).push(path);
        path.addEventListener('pointerenter', () => setHot(pair.model.cve));
        path.addEventListener('pointerleave', () => setHot(null));
        svg.append(path);
      };
      curve(a.right + 4, a.y + a.height / 2, e.x - 6, e.y + e.height / 2);
      if (ar.width) curve(e.right + 6, e.y + e.height / 2, ar.x, ar.y + ar.height / 2);
    }
    const foot = document.createElement('div');
    foot.className = 'layout-foot';
    const few = (data && data.first_total) || 0;
    foot.append(
      document.createTextNode(
        split.libs.length +
          ' of the ' +
          few.toLocaleString('en-US') +
          ' are in libraries. You rarely choose them: they arrive with something else. Drop a lock file or SBOM to see which are yours.'
      )
    );
    if (split.hidden > 0) {
      foot.append(
        document.createTextNode(' ' + split.hidden + ' more are in libraries we cannot place.')
      );
    }
    box.append(foot);
  }

  function render() {
    renderHeadline();
    renderKey();
    renderLens();
    renderLayoutView();
    renderList();
    plot.setData(data);
  }

  $('latest-clear').addEventListener('click', () => {
    place = null;
    shown = 8;
    render();
  });

  return { route, reload, fit, mount };}
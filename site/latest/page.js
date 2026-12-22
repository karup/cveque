// The first page: the headline with its period, the field, the picture of
// every new CVE and the ranked list on the right. The numbers and the words
// come from site/latest/model.js; this file puts them on the page and listens
// to it. Data reaches the page through the api client only, and as text: no
// markup strings, no inline handlers.

import { extractCves } from '../logic.js';
import { createPlot } from './plot.js';
import {
  PERIODS,
  PERIOD_WORDS,
  filterRows,
  headlineFew,
  latestHash,
  legendEntries,
  rowModel,
  emptyText,
} from './model.js';

const $ = (id) => document.getElementById(id);

// The initials of a product, when we have no logo for it: the two letters the
// mock uses, first letters of the words, at most two.
function initials(name) {
  const letters = String(name)
    .split(/\s+/)
    .map((word) => (word.match(/[a-z0-9]/i) || [''])[0].toUpperCase())
    .join('')
    .slice(0, 2);
  return letters || '?';
}

/**
 * startLatestPage({api, onRunThis, onGoList, onError, onSay}) starts the
 * page. route({view, layout, period}) is called by the router on every hash
 * change; it loads the period when it changes and renders the view. The
 * returned object carries reload() for the Retry of the error banner.
 */
export function startLatestPage({ api, onRunThis, onGoList, onError, onSuccess, onSay }) {
  let data = null;
  let period = 'week';
  let query = '';
  let shown = 8;
  let hot = null;
  let loading = false;
  let token = 0; // the answer of an old period never lands on a new one
  let started = false;

  const plot = createPlot($('latest-c'), $('latest-labels'));
  const rowByCve = new Map();

  function mount() {
    if (started) return;
    started = true;
    plot.mount();
    fit();
    window.addEventListener('resize', fit);
    $('latest-form').addEventListener('submit', (event) => {
      event.preventDefault();
      submitField();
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
    // a new period asks for a new answer; the first visit asks for the week
    if (r.period !== period) load(r.period);
    else if (!data && !loading) load(period);
    render();
  }

  // --- the field ------------------------------------------------------------

  function submitField() {
    const text = $('latest-q').value;
    const ids = extractCves(text);
    if (ids.length > 0) {
      // CVE IDs go to the list, ranked there
      if (onGoList) onGoList(text);
      return;
    }
    const q = text.trim();
    if (!q) {
      $('latest-q').focus();
      return;
    }
    // a product name filters the ranked list
    query = q;
    shown = 8;
    render();
    if (onSay) onSay(filterRows(rowsOf(data), query).length + ' of the ranked CVEs match ' + q + '.');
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
  }

  function rowNode(model, t) {
    const details = document.createElement('details');
    details.className = 'lt-row';
    details.dataset.cve = model.cve;
    const summary = document.createElement('summary');
    const box = document.createElement('span');
    box.className = 'lt-box';
    box.setAttribute('aria-hidden', 'true');
    box.append(document.createTextNode(initials(model.name)));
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
      // the period lives in the hash, so Back works
      window.location.hash = latestHash('rank', select.value);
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
    const filtered = filterRows(all, query);
    head.textContent = data ? String(filtered.length) : '';
    clear.hidden = !query;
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
      quiet.textContent = emptyText(query);
      rows.append(quiet);
    }
    $('latest-list-title').textContent = query ? query : 'Fix first';
  }

  function render() {
    renderHeadline();
    renderKey();
    renderList();
    plot.setData(data);
  }

  $('latest-clear').addEventListener('click', () => {
    query = '';
    shown = 8;
    render();
  });

  return { route, reload, fit, mount };
}
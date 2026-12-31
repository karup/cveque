// Part 39: the how page: the address, the ways in (the footer link
// of every view and Back with the scroll place), the focus and the title,
// the text standing without data, the widths and themes, the links of the
// page, the Export button off with its reason, and the CVE panel's two links
// and the sentence for an attacked and a P2 CVE.
// estimate: 120 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

const HOW_TITLE = 'How this works - CVEQue';
const LINK_TEXT = 'How this works, and what it cannot tell you';
// The five sources of the page, with their addresses.
const SOURCES = [
  ['NVD', 'https://nvd.nist.gov/'],
  ["CISA's list of known exploited vulnerabilities", 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
  ['EPSS by FIRST', 'https://www.first.org/epss/'],
  ['OSV', 'https://osv.dev/'],
  ['CISA directive BOD 26-04', 'https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk'],
];
// The two CVEs of the panel checks: one CISA lists as attacked, one P2 the
// data does not list. Both stand in the mock set.
const ATTACKED = 'CVE-2021-44228';
const P2 = 'CVE-2023-22501';

export default async function ({ open, check, servers }) {
  // the layout viewport, not window.innerWidth: on a phone Chrome zooms the
  // page out when content overflows, and innerWidth then tells the zoomed
  // width, hiding the overflow this check must find
  const noScroll = `document.documentElement.scrollWidth - document.documentElement.clientWidth`;

  // --- the view itself: address, focus, title, menu, text, links, date ----
  {
    const pg = await open(servers.main + '/?theme=light#how', { w: 1440, h: 1000 });
    try {
      const view = await waitFor(pg, `document.body.dataset.view === 'how'`, 8000);
      check('the address #how opens the how view', view);
      const shapes = await pg.ev(`(() => {
        const sec = document.getElementById('how-view');
        const shown = (id) => { const n = document.getElementById(id); return !!n && getComputedStyle(n).display !== 'none'; };
        return {
          sectionShown: !!sec && getComputedStyle(sec).display !== 'none',
          othersHidden: !shown('latest-view') && !shown('env-view') && !shown('start-screen') && !shown('results-screen'),
          current: document.querySelector('.viewnav a[aria-current=page]') !== null,
          title: document.title,
          focus: document.activeElement ? document.activeElement.id : null,
          h1: document.getElementById('how-title').textContent,
          dts: [...document.querySelectorAll('.how-order dt')].map((d) => d.textContent.trim()),
          glyphs: [...document.querySelectorAll('.how-order dt svg.g')].length,
          h2s: [...document.querySelectorAll('#how-view h2')].map((h) => h.textContent),
          limits: document.querySelectorAll('#how-view .how-limits > li').length,
          rows: [...document.querySelectorAll('.how-table tbody tr')].map((tr) => [...tr.children].map((c) => c.textContent)),
          caption: document.querySelector('.how-table caption').textContent,
          heads: [...document.querySelectorAll('.how-table thead th')].map((t) => t.textContent),
          exportDisabled: document.getElementById('export-btn').disabled,
          exportReason: document.getElementById('export-btn').title,
          scroll: ${noScroll},
        };
      })()`);
      check(
        'the section stands alone and no menu entry is current',
        shapes.sectionShown && shapes.othersHidden && shapes.current === false,
        JSON.stringify(shapes)
      );
      check('the page title says ' + HOW_TITLE, shapes.title === HOW_TITLE, shapes.title);
      check('the focus goes to the h1', shapes.focus === 'how-title', shapes.focus);
      check('the h1 is the sentence of the how page', shapes.h1 === 'How this works, and what it cannot tell you', shapes.h1);
      check(
        'the priorities stand as a definition list with their signs',
        shapes.dts.join('|') === 'P1+|P1|P2|P3|P4|Not rated yet' && shapes.glyphs === 6,
        JSON.stringify(shapes.dts) + ' glyphs ' + shapes.glyphs
      );
      check(
        'the six headings stand',
        shapes.h2s.join('|') ===
          'The order|Your systems|Checking a GitHub repo|What it cannot tell you|How good is the order?|Where the data comes from',
        shapes.h2s.join('|')
      );
      // the part about the repo check stands with its three sentences, word
      // for word, between "Your systems" and "What it cannot tell you"
      const repoHow = await pg.ev(`(() => {
        const h2 = [...document.querySelectorAll('#how-view h2')].find((h) => h.textContent === 'Checking a GitHub repo');
        if (!h2) return null;
        const ps = [];
        let n = h2.nextElementSibling;
        while (n && n.tagName !== 'H2') {
          if (n.tagName === 'P') ps.push(n.textContent);
          n = n.nextElementSibling;
        }
        return ps;
      })()`);
      check(
        'the checking-a-repo part stands with its three sentences',
        Array.isArray(repoHow) &&
          repoHow.length === 3 &&
          repoHow[0] ===
            'The page asks GitHub for the list of packages in a public repo. That list also counts test and example folders. It names the package lists it cannot read. For a tag, a release or a commit it reads the package files as they were then. It then asks OSV, a public database, which known flaws those versions have, and ranks the CVEs like all others.' &&
          repoHow[1] ===
            'GitHub sees which repos you check. OSV sees the names and versions of the packages. Nothing is asked before you add or check a repo.' &&
          repoHow[2] ===
            'A match means the version has the flaw. It does not mean that your code uses that part. Tools for tests and development count too. Packages without an exact version, the operating system and copied code cannot be checked this way.',
        JSON.stringify(repoHow)
      );
      check('the six limits stand', shapes.limits === 6, String(shapes.limits));
      check(
        'the table of the look back holds its caption, heads and rows',
        shapes.caption === 'Where those 60 stood on 25 June 2026' &&
          shapes.heads.join('|') === 'Group|CVEs in it|Attacked later|That is one in' &&
          shapes.rows.length === 4 &&
          shapes.rows[0].join('|') === 'P1|7,588|13|about 580' &&
          shapes.rows[3].join('|') === 'P3, P4 or no score|112,872|5|about 22,600',
        JSON.stringify(shapes.rows)
      );
      check(
        'the Export button is off with its reason',
        shapes.exportDisabled === true && shapes.exportReason.length > 0,
        JSON.stringify({ off: shapes.exportDisabled, why: shapes.exportReason })
      );
      check('the how page does not scroll sideways at 1440', shapes.scroll <= 0, String(shapes.scroll));
      // every external link of the page: the address written above, and the
      // window safety
      const links = await pg.ev(`[...document.querySelectorAll('#how-view a[href^="http"]')].map((a) => ({
        text: a.textContent, href: a.href, rel: a.getAttribute('rel') || '', target: a.target,
      }))`);
      const bad = [];
      for (const [text, href] of SOURCES) {
        const hit = links.find((l) => l.text === text);
        if (!hit) bad.push('missing link: ' + text);
        else {
          if (hit.href !== href) bad.push(text + ' href ' + hit.href);
          if (!hit.rel.includes('noopener')) bad.push(text + ' rel ' + hit.rel);
          if (hit.target !== '_blank') bad.push(text + ' target ' + hit.target);
        }
      }
      check(
        'every link of the page has the address written above and noopener',
        bad.length === 0 && links.length === SOURCES.length,
        bad.join(' | ') || links.length + ' links'
      );
      // the date span tells the same as the header, the one source of both:
      // the header's line without its "Data from" prefix and its full stop,
      // because the sentence around the span says "is from" and closes it
      const dated = await waitFor(
        pg,
        `document.getElementById('data-from').textContent.length > 0 && document.getElementById('how-data-from').textContent.length > 0`,
        10000
      );
      const datePair = await pg.ev(`(() => {
        const head = document.getElementById('data-from').textContent;
        const how = document.getElementById('how-data-from').textContent;
        return { head, how };
      })()`);
      check(
        'the data date stands and is the header\u2019s, from the one source',
        dated &&
          datePair.how === datePair.head.replace(/^Data from /, '').replace(/\.$/, '') &&
          /^\d{1,2} \w{3} \d{4}/.test(datePair.how),
        JSON.stringify(datePair)
      );
      // a resize, which is what a full-page capture does, must not bring the
      // environment under the how page or take the foot away
      await pg.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1600, deviceScaleFactor: 1, mobile: false });
      await sleep(600);
      const afterResize = await pg.ev(`(() => ({
        mapOpen: document.body.classList.contains('map-open'),
        env: getComputedStyle(document.getElementById('env-view')).display,
        foot: getComputedStyle(document.querySelector('footer')).display,
        how: getComputedStyle(document.getElementById('how-view')).display,
        scroll: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      }))()`);
      check(
        'a resize keeps the how page alone, with its foot',
        afterResize.mapOpen === false &&
          afterResize.env === 'none' &&
          afterResize.foot !== 'none' &&
          afterResize.how === 'block' &&
          afterResize.scroll <= 0,
        JSON.stringify(afterResize)
      );
      const logA = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console message on the how page', logA.length === 0, logA.join(' | '));
    } finally {
      pg.close();
    }
  }

  // --- the ways in: the footer link of every view, and Back ---------------
  {
    const pg = await open(servers.main + '/?theme=light#latest', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      // the scroll place of the first page, for the Back check below
      await pg.ev(`window.scrollTo(0, 600)`);
      await sleep(200);
      const before = await pg.ev(`window.scrollY`);
      for (const [hash, navId] of [
        ['#latest', 'nav-latest'],
        ['#environment', 'nav-env'],
        ['#compare', 'nav-compare'],
        ['#list', 'nav-list'],
      ]) {
        await pg.ev(`window.location.hash = ${JSON.stringify(hash)}`);
        await sleep(350);
        const foot = await pg.ev(`(() => {
          const foot = document.querySelector('footer');
          const a = foot.firstElementChild;
          return {
            first: a ? a.className : null,
            href: a ? a.getAttribute('href') : null,
            text: a ? a.textContent : null,
            current: document.getElementById(${JSON.stringify(navId)}).getAttribute('aria-current'),
            exportOff: document.getElementById('export-btn').disabled,
          };
        })()`);
        check(
          'the footer link stands first on ' + hash,
          foot.first === 'foot-how' && foot.href === '#how' && foot.text === LINK_TEXT,
          JSON.stringify(foot)
        );
        check('the menu entry of ' + hash + ' is the current one', foot.current === 'page', String(foot.current));
        check('the Export button is on in ' + hash, foot.exportOff === false);
        // in, through the link, and back out with the scroll the browser keeps
        await pg.ev(`document.querySelector('footer .foot-how').click()`);
        const inView = await waitFor(pg, `document.body.dataset.view === 'how'`, 8000);
        check('the footer link opens the how page from ' + hash, inView);
        await pg.ev(`history.back()`);
        const back = await waitFor(pg, `document.body.dataset.view !== 'how' && window.location.hash === ${JSON.stringify(hash)}`, 8000);
        const view = await pg.ev(`document.body.dataset.view`);
        check('Back leads back to ' + hash, back && view === hash.slice(1), view);
        if (hash === '#latest') {
          await sleep(400);
          const after = await pg.ev(`window.scrollY`);
          check('Back keeps the scroll place the browser keeps', Math.abs(after - before) <= 100, before + ' -> ' + after);
        }
      }
      const logB = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console message on the tour of the views', logB.length === 0, logB.join(' | '));
    } finally {
      pg.close();
    }
  }

  // --- the text stands without data: /data/ blocked ------------------------
  {
    const pg = await open(servers.noData + '/?theme=light#how', { w: 1360, h: 1000 });
    try {
      await waitFor(pg, `document.body.dataset.view === 'how'`, 8000);
      await sleep(800);
      const text = await pg.ev(`(() => {
        const t = (id) => { const n = document.getElementById(id); return n ? n.textContent : null; };
        return {
          lede: document.querySelector('#how-view .how-lede').textContent,
          last: [...document.querySelectorAll('#how-view > p')].pop().textContent,
          sources: document.querySelectorAll('#how-view .how-sources > li').length,
          small: document.querySelector('#how-view p.small').textContent,
          date: document.getElementById('how-data-from').textContent,
          line: document.getElementById('how-date-line').hidden,
        };
      })()`);
      check(
        'the lede stands without data',
        text.lede === 'CVEQue sorts published security flaws (CVEs) by what to fix first. It uses three public answers: do attackers already use it, how likely is an attack in the next 30 days, and how bad would it be.',
        text.lede
      );
      check(
        'the five sources and the two last sentences stand without data',
        text.sources === 5 &&
          text.last === 'This page is a starting point, not a promise. The decision is yours.' &&
          text.small.startsWith("The severity and CISA's two answers are today's values"),
        JSON.stringify({ sources: text.sources, last: text.last })
      );
      check('the sentence with the date is left out while no data is there', text.date === '' && text.line === true, JSON.stringify(text));
      const logC = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console message without data', logC.length === 0, logC.join(' | '));
    } finally {
      pg.close();
    }
  }

  // --- no sideways scroll at 320, 390 and 1440, light and dark -------------
  for (const [w, theme] of [[320, 'light'], [320, 'dark'], [390, 'light'], [390, 'dark'], [1440, 'light'], [1440, 'dark']]) {
    const pg = await open(servers.main + '/?theme=' + theme + '#how', { w, h: 900 });
    try {
      await waitFor(
        pg,
        `document.body.dataset.view === 'how' && document.getElementById('how-title').getBoundingClientRect().width > 0`,
        15000
      );
      await sleep(300);
      const geo = await pg.ev(`(() => ({
        scroll: ${noScroll},
        h1: document.getElementById('how-title').getBoundingClientRect().width,
        inner: document.documentElement.clientWidth,
      }))()`);
      check(
        'no sideways scroll at ' + w + ' ' + theme,
        geo.scroll <= 0 && geo.h1 > 0 && geo.h1 <= geo.inner,
        JSON.stringify(geo)
      );
    } finally {
      pg.close();
    }
  }

  // --- print: black on white, and every word of it stands ------------------
  {
    const pg = await open(servers.main + '/?theme=dark#how', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `document.body.dataset.view === 'how'`, 8000);
      await pg.send('Emulation.setEmulatedMedia', { media: 'print' });
      await sleep(400);
      const printed = await pg.ev(`(() => {
        const sec = document.getElementById('how-view');
        const hidden = [...sec.querySelectorAll('*')].filter(
          (n) => getComputedStyle(n).display === 'none' || getComputedStyle(n).visibility === 'hidden'
        ).length;
        const text = sec.textContent;
        return {
          matches: window.matchMedia('print').matches,
          ink: getComputedStyle(document.getElementById('how-title')).color,
          bg: getComputedStyle(document.body).backgroundColor,
          link: getComputedStyle(sec.querySelector('a')).color,
          hidden,
          whole: text.includes('Where those 60 stood on 25 June 2026') && text.includes('The decision is yours.'),
        };
      })()`);
      check(
        'the how page prints black on white, with every word of it',
        printed.matches &&
          printed.ink === 'rgb(0, 0, 0)' &&
          printed.bg === 'rgb(255, 255, 255)' &&
          printed.link === 'rgb(0, 0, 0)' &&
          printed.hidden === 0 &&
          printed.whole === true,
        JSON.stringify(printed)
      );
      const logE = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console message on the print tour', logE.length === 0, logE.join(' | '));
    } finally {
      pg.close();
    }
  }

  // --- the CVE panel: the two links and the sentence -----------------------
  {
    const pg = await open(servers.main + '/?theme=light#list', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('start-screen').hidden || !document.getElementById('results-screen').hidden`, 8000);
      await pg.ev(`(()=>{const i=document.getElementById('cve-text');i.value=${JSON.stringify(ATTACKED + '\n' + P2)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 2`, 20000);
      await sleep(400);
      // the terms boxes: the link stands as their last line
      const terms = await pg.ev(`[...document.querySelectorAll('details.terms')].map((d) => {
        const last = d.lastElementChild;
        const a = last ? last.querySelector('a') : null;
        return { cls: last ? last.className : null, href: a ? a.getAttribute('href') : null, text: a ? a.textContent : null };
      })`);
      check(
        'the how link stands as the last line of both terms boxes',
        terms.length === 2 && terms.every((t) => t.cls === 'terms-how' && t.href === '#how' && t.text === LINK_TEXT),
        JSON.stringify(terms)
      );

      const factsOf = (dt) => pg.ev(`(() => {
        const row = [...document.querySelectorAll('#cve-panel .cp-facts > div')].find((d) => d.querySelector('dt').textContent === ${JSON.stringify(dt)});
        if (!row) return null;
        const dd = row.querySelector('dd');
        const a = dd.querySelector('a');
        return {
          text: dd.textContent,
          firstNode: dd.firstChild ? dd.firstChild.nodeType : null,
          link: a ? { text: a.textContent, href: a.href, rel: a.getAttribute('rel') || '', target: a.target } : null,
        };
      })()`);

      // the attacked CVE: the Attacks text is the link to the CISA list
      await pg.ev(`(()=>{const r=[...document.querySelectorAll('#table-body tr.row')].find((x)=>x.querySelector('.c-id').firstChild.textContent===${JSON.stringify(ATTACKED)});r.querySelector('button.x').click();})()`);
      await waitFor(pg, `document.querySelector('#cve-panel .cp-facts') != null`, 8000);
      const attackedFacts = await factsOf('Attacks');
      check(
        'the Attacks text of an attacked CVE is the link to the CISA list',
        !!attackedFacts &&
          attackedFacts.firstNode === 1 &&
          !!attackedFacts.link &&
          attackedFacts.link.href === 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + ATTACKED &&
          attackedFacts.link.rel.includes('noopener') &&
          attackedFacts.link.rel.includes('noreferrer') &&
          attackedFacts.link.target === '_blank',
        JSON.stringify(attackedFacts)
      );
      const attackedChance = await factsOf('Chance of attack');
      check(
        'the chance of attack carries the How EPSS works link after its text',
        !!attackedChance &&
          attackedChance.firstNode === 3 &&
          attackedChance.text.length > 'How EPSS works'.length &&
          !!attackedChance.link &&
          attackedChance.link.text === 'How EPSS works' &&
          attackedChance.link.href === 'https://www.first.org/epss/' &&
          attackedChance.link.rel.includes('noopener') &&
          attackedChance.link.target === '_blank',
        JSON.stringify(attackedChance)
      );
      const attackedReason = await pg.ev(`document.querySelectorAll('#cve-panel .cp-reason').length`);
      check('an attacked CVE carries no "no known attacks" sentence', attackedReason === 0, String(attackedReason));
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(400);

      // the P2 CVE: the Attacks text stays plain, the sentence stands
      await pg.ev(`(()=>{const r=[...document.querySelectorAll('#table-body tr.row')].find((x)=>x.querySelector('.c-id').firstChild.textContent===${JSON.stringify(P2)});r.querySelector('button.x').click();})()`);
      await waitFor(pg, `document.querySelector('#cve-panel .cp-facts') != null`, 8000);
      const p2Facts = await factsOf('Attacks');
      check(
        'the Attacks text of a CVE the list does not hold stays plain',
        !!p2Facts && p2Facts.link === null && p2Facts.text === 'Not on CISA\u2019s list of attacked CVEs',
        JSON.stringify(p2Facts)
      );
      const reason = await pg.ev(`(() => {
        const p = document.querySelector('#cve-panel .cp-reason');
        if (!p) return null;
        const a = p.querySelector('a');
        const body = document.querySelector('#cve-panel .cp-body');
        const kids = [...body.children];
        return {
          count: document.querySelectorAll('#cve-panel .cp-reason').length,
          text: a ? a.textContent : null,
          href: a ? a.getAttribute('href') : null,
          beforeRecord: kids.indexOf(p) < kids.indexOf(body.querySelector('.cp-record')),
        };
      })()`);
      check(
        'the P2 reason ends with the sentence, once, as a link to #how',
        !!reason &&
          reason.count === 1 &&
          reason.text === '"No known attacks" does not mean safe.' &&
          reason.href === '#how' &&
          reason.beforeRecord === true,
        JSON.stringify(reason)
      );
      // the link closes the panel and goes to the how page
      await pg.ev(`document.querySelector('#cve-panel .cp-reason a').click()`);
      const closed = await waitFor(
        pg,
        `!document.getElementById('cve-panel').open && document.body.dataset.view === 'how' && window.location.hash === '#how'`,
        8000
      );
      check('the sentence link closes the panel and opens the how page', closed);
      const logD = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console message on the panel tour', logD.length === 0, logD.join(' | '));
    } finally {
      pg.close();
    }
  }
}

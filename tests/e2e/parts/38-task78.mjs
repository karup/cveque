// Part 38: task 78, the order inside P2 and its label, in the browser. Your
// list with a leading P2 above a P2 with a higher EPSS, the quiet label beside
// the id, the CVE panel sentence, the terms entry, the environment list and the
// card in the drawing, and the 390 px phone in light and dark. The mock set
// holds the CVEs: CVE-2023-22501 leads (automatable, full control, neither
// worked out); CVE-2026-123634 and CVE-2021-32626 are P2 that do not lead, one
// of them with a higher EPSS than the lead.
// estimate: 70 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

// The three CVEs of Your list: the lead and two P2 rows that do not lead.
const LEAD = 'CVE-2023-22501';
const HIGH = 'CVE-2026-123634'; // P2, no lead, the higher EPSS of the two
const ESTIMATED = 'CVE-2021-32626'; // P2, worked out, no lead
const IDS = [LEAD, HIGH, ESTIMATED];
const LABEL = 'Easy to automate, full control';

export default async function ({ open, check, servers, ports }) {
  // Rank the three CVEs in Your list and wait for the three rows.
  const rankThree = async (pg) => {
    await waitFor(pg, `!document.getElementById('start-screen').hidden || !document.getElementById('results-screen').hidden`, 8000);
    await pg.ev(`(()=>{const i=document.getElementById('cve-text');i.value=${JSON.stringify(IDS.join('\n'))};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await pg.ev(`document.getElementById('rank-btn').click()`);
    await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 3`, 20000);
    await sleep(400);
  };

  // The rows of the table in order, with their labels and the Details name.
  const rowInfo = `(() => [...document.querySelectorAll('#table-body tr.row')].map((r) => {
    const id = r.querySelector('.c-id');
    const btn = r.querySelector('button.x');
    return {
      cve: id && id.firstChild ? id.firstChild.textContent : null,
      tags: [...r.querySelectorAll('.tag-exploit')].map((t) => t.textContent),
      aria: btn ? btn.getAttribute('aria-label') : null,
    };
  }))()`;

  // The geometry of one row's id and label at the current width.
  const geoOf = (cve) => `(() => {
    const r = [...document.querySelectorAll('#table-body tr.row')].find((x) => x.querySelector('.c-id').firstChild.textContent === ${JSON.stringify(cve)});
    if (!r) return null;
    const id = r.querySelector('.c-id');
    const tag = r.querySelector('.tag-exploit');
    const box = tag ? tag.getBoundingClientRect() : null;
    return {
      idText: id.firstChild.textContent,
      idClipped: id.scrollWidth > id.clientWidth + 1,
      scroll: document.documentElement.scrollWidth - window.innerWidth,
      tagText: tag ? tag.textContent : null,
      tagRight: box ? Math.round(box.right) : null,
      innerWidth: window.innerWidth,
    };
  })()`;

  {
    // --- Your list: the lead above the higher EPSS, the label, the panel and
    // --- the terms (light, 1360 px)
    const pg = await open(servers.main + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await rankThree(pg);
      const rows = await pg.ev(rowInfo);
      check(
        'Your list puts the leading P2 above the P2 with the higher EPSS',
        rows.map((r) => r.cve).join(',') === IDS.join(','),
        rows.map((r) => r.cve).join(',')
      );
      const lead = rows.find((r) => r.cve === LEAD);
      const high = rows.find((r) => r.cve === HIGH);
      const est = rows.find((r) => r.cve === ESTIMATED);
      check(
        'the leading row carries the order label and the two that do not lead carry none',
        !!lead && lead.tags.length === 1 && lead.tags[0] === LABEL &&
          !!high && high.tags.length === 0 && !!est && est.tags.length === 0,
        JSON.stringify(rows)
      );
      check(
        'the Details name of the leading row carries the label as text',
        !!lead && lead.aria === 'Details for ' + LEAD + ', easy to automate, full control',
        lead && lead.aria
      );
      // the CVE panel says the order and its sentence
      await pg.ev(`(()=>{const r=[...document.querySelectorAll('#table-body tr.row')].find((x)=>x.querySelector('.c-id').firstChild.textContent===${JSON.stringify(LEAD)});r.querySelector('button.x').click();})()`);
      await waitFor(pg, `document.querySelector('#cve-panel .cp-facts') != null`, 8000);
      const panel = await pg.ev(`(() => {
        const row = [...document.querySelectorAll('#cve-panel .cp-facts div')].find((d) => d.querySelector('dt') && d.querySelector('dt').textContent === ${JSON.stringify(LABEL)});
        return row ? { dt: row.querySelector('dt').textContent, dd: row.querySelector('dd').textContent } : null;
      })()`);
      check(
        'the CVE panel says the order and its sentence',
        !!panel && panel.dd === 'CISA says this attack can be automated and gives full control, so it comes first inside P2.',
        JSON.stringify(panel)
      );
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // the terms name the label after "Public exploit"
      await pg.ev(`(()=>{const d=document.querySelectorAll('details.terms')[1];if(!d.open)d.querySelector('summary').click();})()`);
      await sleep(200);
      const terms = await pg.ev(`(() => {
        const d = document.querySelectorAll('details.terms')[1];
        const row = [...d.querySelectorAll('div')].find((x) => x.querySelector('dt') && x.querySelector('dt').textContent === ${JSON.stringify(LABEL)});
        return { dts: [...d.querySelectorAll('dt')].map((t) => t.textContent), dd: row ? row.querySelector('dd').textContent : null };
      })()`);
      check(
        'the terms name the label one entry after "Public exploit"',
        terms.dts.join('|') === 'CVSS|EPSS|KEV|Your limits|Public exploit|' + LABEL &&
          terms.dd === 'CISA says so. Such a CVE comes first inside P2. It does not change the priority.',
        JSON.stringify(terms)
      );
      const logA = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on Your list', logA.length === 0, logA.join(' | '));
    } finally {
      pg.close();
    }
  }

  {
    // --- the environment: the list and the card in the drawing (light)
    const pg = await open(servers.main + '/?theme=light&debug#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 8000);
      const box = await pg.ev(`(() => { const b = document.getElementById('empty-example'); b.scrollIntoView({ block: 'nearest' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      await pg.mouse('mouseMoved', box.x, box.y);
      await pg.mouse('mousePressed', box.x, box.y);
      await pg.mouse('mouseReleased', box.x, box.y);
      await waitFor(pg, `document.querySelectorAll('#run-list .sys').length > 0`, 15000);
      await waitFor(pg, `(window.__cpv.store.state.findings || []).length > 0`, 15000);
      await sleep(1200);
      // the store holds leading P2 findings, and a plain P2 of the same system
      const picks = await pg.ev(`(() => {
        const st = window.__cpv.store.state;
        const lead = st.findings.find((r) => r.leads === true);
        if (!lead) return null;
        const plain = st.findings.find((r) => r.priority === 'P2' && r.leads !== true && r.system === lead.system);
        return { leadCve: lead.cve, sysId: lead.system, plainCve: plain ? plain.cve : null, leads: st.findings.filter((r) => r.leads === true).length };
      })()`);
      check('the example holds leading P2 findings', !!picks && picks.leads > 0, JSON.stringify(picks));
      if (picks) {
        // the labels of one row, by the CVE id, in a list of the given shape
        const cardTags = (cve) => pg.ev(`(() => {
          const r = [...document.querySelectorAll('#map-card .map-first-row')].find((x) => { const b = x.querySelector('.map-first-idline b'); return b && b.textContent === ${JSON.stringify(cve)}; });
          return r ? [...r.querySelectorAll('.tag-exploit')].map((t) => t.textContent) : null;
        })()`);
        const fixTags = (cve) => pg.ev(`(() => {
          const r = [...document.querySelectorAll('#fix-list .fix-cve-row')].find((x) => { const id = x.querySelector('.fix-cve-id'); return id && id.firstChild && id.firstChild.textContent === ${JSON.stringify(cve)}; });
          return r ? [...r.querySelectorAll('.tag-exploit')].map((t) => t.textContent) : null;
        })()`);

        // the card in the drawing: the system, narrowed to P2, in full
        await pg.ev(`window.__cpv.ctx.select(${JSON.stringify(picks.sysId)})`);
        await waitFor(pg, `!document.getElementById('map-card').hidden`, 8000);
        await pg.ev(`document.querySelector('#env-counters .counter[data-focus-key="filter-p2"]').click()`);
        await sleep(600);
        await pg.ev(`(() => { const b = document.querySelector('#map-card [data-focus-key="more-own-${picks.sysId}"]'); if (b) b.click(); })()`);
        await sleep(500);
        const cardLead = await cardTags(picks.leadCve);
        check(
          'the card carries the order label on the leading row',
          Array.isArray(cardLead) && cardLead.length === 1 && cardLead[0] === LABEL,
          JSON.stringify(cardLead)
        );
        const cardPlain = picks.plainCve ? await cardTags(picks.plainCve) : 'none';
        check(
          'the card carries no order label on the plain P2 row',
          cardPlain === 'none' || (Array.isArray(cardPlain) && cardPlain.length === 0),
          JSON.stringify(cardPlain)
        );
        await pg.ev(`window.__cpv.ctx.select(null)`);

        // the Lists form: every system, the lead's system in full
        await pg.ev(`document.getElementById('form-lists').click()`);
        await waitFor(pg, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 8000);
        await pg.ev(`(() => { const b = document.querySelector('#fix-list [data-focus-key="more-groups"]'); if (b) b.click(); })()`);
        await sleep(400);
        await pg.ev(`(() => { const b = document.querySelector('#fix-list [data-focus-key="more-${picks.sysId}"]'); if (b) b.click(); })()`);
        await sleep(400);
        const fixLead = await fixTags(picks.leadCve);
        check(
          'the environment list carries the order label on the leading row',
          Array.isArray(fixLead) && fixLead.length === 1 && fixLead[0] === LABEL,
          JSON.stringify(fixLead)
        );
        const fixPlain = picks.plainCve ? await fixTags(picks.plainCve) : 'none';
        check(
          'the environment list carries no order label on the plain P2 row',
          fixPlain === 'none' || (Array.isArray(fixPlain) && fixPlain.length === 0),
          JSON.stringify(fixPlain)
        );
      }
      const logB = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the environment', logB.length === 0, logB.join(' | '));
    } finally {
      pg.close();
    }
  }

  {
    // --- the 390 px phone, light: the list holds its width with the label
    const pg = await open(servers.main + '/?theme=light#list', { w: 390, h: 844 });
    try {
      await rankThree(pg);
      const geo = await pg.ev(geoOf(LEAD));
      check(
        'at 390 px light the leading P2 keeps its id and the label, with no sideways scroll',
        !!geo && geo.idText === LEAD && geo.idClipped === false && geo.scroll <= 0 &&
          geo.tagText === LABEL && geo.tagRight <= geo.innerWidth + 1,
        JSON.stringify(geo)
      );
    } finally {
      pg.close();
    }
  }

  {
    // --- the 390 px phone, dark: the same, and the label wears the ink
    const pg = await open(servers.main + '/?theme=dark#list', { w: 390, h: 844 });
    try {
      await rankThree(pg);
      const geo = await pg.ev(geoOf(LEAD));
      check(
        'at 390 px dark the leading P2 keeps its id and the label, with no sideways scroll',
        !!geo && geo.idText === LEAD && geo.idClipped === false && geo.scroll <= 0 &&
          geo.tagText === LABEL && geo.tagRight <= geo.innerWidth + 1,
        JSON.stringify(geo)
      );
      // the label wears the normal text colour in dark too (the contrast rule
      // is held by the unit test; here the computed colour is read)
      const colors = await pg.ev(`(() => {
        const t = document.querySelector('#table-body tr.row .tag-exploit');
        const probe = document.createElement('span');
        probe.style.color = 'var(--ink)';
        document.body.append(probe);
        const ink = getComputedStyle(probe).color;
        probe.remove();
        return { tag: t ? getComputedStyle(t).color : null, ink };
      })()`);
      check(
        'the label wears the normal ink in dark',
        !!colors.tag && colors.tag === colors.ink,
        JSON.stringify(colors)
      );
    } finally {
      pg.close();
    }
  }
}
// Part 02: the list on the phone and the pager: no sideways scroll at 360, the 620-id pager, and the three export buttons on one even row at 360 and 390.
// estimate: 22 seconds (the runner runs the longest parts first)

import { sleep, waitFor, pagerIds } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 10. no sideways scroll at 360 px
    const phone = await open(servers.main + '/?sample&theme=light#list', { w: 360, h: 800 });
    try {
      await waitFor(phone, `document.querySelectorAll('#table-body tr.row').length > 0`);
      // task 69: the label stands in the phone form of the table too, and the
      // row wraps instead of pushing the page sideways
      const phone69 = await phone.ev(`(() => {
        const r = [...document.querySelectorAll('#table-body tr.row')].find((x) => x.querySelector('.c-id').firstChild.textContent === 'CVE-2022-0001');
        return { tagged: !!(r && r.querySelector('.tag-exploit')), scroll: document.documentElement.scrollWidth - window.innerWidth };
      })()`);
      check('the phone table carries the label', phone69.tagged, JSON.stringify(phone69));
      const scroll = await phone.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('no sideways scroll at 360', scroll <= 0, String(scroll));
    } finally {
      phone.close();
    }
  }

  {
    // A5: paging moves the table into view, announces, and keeps focus sane.
    // The IDs are the real set's own (the first 620 of its 1,528), so the
    // answers are the real ones: 620 ranked, 7 pages of 100, and the P4 group
    // holds 236.
    const bigIds = await pagerIds(620);
    const pager = await open(servers.main + '/#list');
    try {
      await pager.ev(`(()=>{const i=document.querySelector('#cve-text');i.value=${JSON.stringify(bigIds)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
      await pager.ev(`document.querySelector('#rank-btn').click()`);
      await waitFor(pager, `document.querySelector('#list-title').textContent.includes('620')`);
      await pager.ev(`document.querySelector('#next-page').click()`);
      await sleep(900);
      const showing1 = await pager.ev(`document.querySelector('#showing').textContent`);
      const status1 = await pager.ev(`document.querySelector('#status').textContent`);
      const tableTop = await pager.ev(`document.querySelector('.tw').getBoundingClientRect().top`);
      check('next page shows page 2', showing1.includes('101 to 200'), showing1);
      check('paging announced', status1 === 'Page 2 of 7', status1);
      check('table start in view after paging', tableTop >= -8 && tableTop < 200, String(tableTop));
      for (let i = 0; i < 6; i++) {
        await pager.ev(`(()=>{const b=document.querySelector('#next-page');if(!b.disabled)b.click()})()`);
        await sleep(250);
      }
      await sleep(400);
      const focusOn = await pager.ev(`document.activeElement.id`);
      check('focus leaves a disabled Next', focusOn === 'prev-page', focusOn);
      await pager.ev(`document.querySelector('[data-group=P4]').click()`);
      await sleep(300);
      const clamped = await pager.ev(`document.querySelector('#showing').textContent`);
      // the P4 group of the real 620 holds 236, so 3 pages; the pager stood on
      // page 7 and clamps to the last one, page 3 (201 to 236)
      check('a smaller result set clamps the page', clamped === 'Showing 201 to 236 of 236', clamped);
      await pager.ev(`document.querySelector('[data-group=P4]').click()`);
      await sleep(200);
    } finally {
      pager.close();
    }
  }

  {
    // A7: the three export buttons share one even row on a phone, at 360 and 390
    const expPhone = await open(servers.main + '/?sample#list', { w: 360, h: 900 });
    try {
      await waitFor(expPhone, `document.querySelectorAll('#table-body tr.row').length > 0`);
      const boxesAt = async () =>
        expPhone.ev(
          `[...document.querySelectorAll('.tools .btn')].map((b)=>{const r=b.getBoundingClientRect();return {top:Math.round(r.top),w:Math.round(r.width),over:b.scrollWidth>b.clientWidth+1}})`
        );
      const at360 = await boxesAt();
      const oneRow = (bs) => bs.length === 3 && Math.max(...bs.map((b) => b.top)) - Math.min(...bs.map((b) => b.top)) <= 1;
      const even = (bs) => Math.max(...bs.map((b) => b.w)) - Math.min(...bs.map((b) => b.w)) <= 2;
      check(
        'export buttons sit on one even row at 360',
        oneRow(at360) && even(at360) && at360.every((b) => !b.over),
        JSON.stringify(at360)
      );
      await expPhone.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 900, deviceScaleFactor: 1, mobile: false });
      await sleep(300);
      const at390 = await boxesAt();
      check(
        'export buttons sit on one even row at 390',
        oneRow(at390) && even(at390) && at390.every((b) => !b.over),
        JSON.stringify(at390)
      );
      // task 69: at 390 px the page holds its width with the labels in the table
      const scroll390 = await expPhone.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('no sideways scroll at 390', scroll390 <= 0, String(scroll390));
      // 15-1: the terms list is one column on a phone
      await expPhone.ev(`(()=>{const d=document.querySelectorAll('details.terms')[1];if(!d.open)d.querySelector('summary').click();})()`);
      await sleep(200);
      const cols = await expPhone.ev(`getComputedStyle(document.querySelectorAll('details.terms')[1].querySelector('dl')).gridTemplateColumns`);
      check('terms list is one column on a phone', cols.split(' ').length === 1, cols);
    } finally {
      expPhone.close();
    }
  }
}

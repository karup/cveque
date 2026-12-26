// Part 18: the header at seven widths, 19-2, and the phone bar with its pause
// and its switches gone, 19-3.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 19-2: the header at seven widths: one line, the logo kept, nothing
    // overlapping, the date out of the header below 1100 and in the foot, the
    // selected link whole, and the fade only where the row goes on
    for (const width of [390, 601, 768, 900, 1010, 1100, 1440]) {
      const hp = await open(servers.main + '/?theme=light#compare', { w: width, h: 900 });
      try {
        await waitFor(hp, `document.body.dataset.view === 'compare'`);
        await sleep(500);
        const geo = await hp.ev(`(() => {
          const bar = document.querySelector('header.bar');
          const vis = (n) => { const r = n.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
          const kids = [...bar.children].filter(vis).map((n) => ({ id: n.id || String(n.className), r: n.getBoundingClientRect() }));
          const overlaps = [];
          for (let i = 0; i < kids.length; i++) {
            for (let j = i + 1; j < kids.length; j++) {
              const a = kids[i].r;
              const b = kids[j].r;
              if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) {
                overlaps.push(kids[i].id + '/' + kids[j].id);
              }
            }
          }
          const links = [...document.querySelectorAll('.viewnav a')].map((a) => Math.round(a.getBoundingClientRect().height));
          const nav = document.querySelector('.viewnav');
          const nb = nav.getBoundingClientRect();
          const cur = document.querySelector('.viewnav a[aria-current=page]');
          const curBox = cur ? cur.getBoundingClientRect() : null;
          const img = [...document.querySelectorAll('.brand img')].find((i) => i.getBoundingClientRect().width > 0);
          const visId = (id) => {
            const n = document.getElementById(id);
            const r = n && n.getBoundingClientRect();
            return !!(r && r.width > 0 && r.height > 0);
          };
          return {
            overlaps,
            links,
            curWhole: !curBox || (curBox.left >= nb.left - 1 && curBox.right <= nb.right + 1),
            logo: img ? { w: Math.round(img.getBoundingClientRect().width), h: Math.round(img.getBoundingClientRect().height) } : null,
            dateHeader: visId('data-from'),
            dateFoot: visId('data-from-foot'),
            mask: getComputedStyle(nav).maskImage !== 'none' || getComputedStyle(nav).webkitMaskImage !== 'none',
            overflow: nav.scrollWidth > nav.clientWidth + 1,
            scrollX: document.documentElement.scrollWidth - window.innerWidth,
          };
        })()`);
        check('the header holds one line at ' + width, geo.overlaps.length === 0, geo.overlaps.join(','));
        check('every link stands on one line at ' + width, geo.links.every((h) => h <= 48), geo.links.join(','));
        check('the selected link is whole at ' + width, geo.curWhole);
        check('the page does not scroll sideways at ' + width, geo.scrollX <= 0, String(geo.scrollX));
        if (width >= 481) {
          check('the logo keeps its size at ' + width, !!geo.logo && geo.logo.h === 32 && geo.logo.w >= 32, JSON.stringify(geo.logo));
        } else {
          check('the phone carries its icon at ' + width, !!geo.logo && geo.logo.h === 24, JSON.stringify(geo.logo));
        }
        if (width < 1100) {
          check('the date moves to the foot below 1100 at ' + width, !geo.dateHeader && geo.dateFoot);
        } else {
          check('the date stays in the header at ' + width, geo.dateHeader && !geo.dateFoot);
        }
        check('the fade marks the row that goes on at ' + width, geo.mask === geo.overflow, 'mask ' + geo.mask + ' overflow ' + geo.overflow);
        // the last link, the one a phone cut off today when it is the current one
        await hp.ev(`window.location.hash = '#list'`);
        await sleep(400);
        const lastWhole = await hp.ev(`(() => {
          const nav = document.querySelector('.viewnav');
          const nb = nav.getBoundingClientRect();
          const cur = document.querySelector('.viewnav a[aria-current=page]');
          if (!cur) return true;
          const r = cur.getBoundingClientRect();
          return r.left >= nb.left - 1 && r.right <= nb.right + 1;
        })()`);
        check('the last link is whole when chosen at ' + width, lastWhole);
      } finally {
        hp.close();
      }
    }
  }

  {
    // 19-3: the phone keeps the picture in the page (the lists below it),
    // and its bar keeps only the pause: the two switches go. A drawing chosen
    // on a wide window comes back when the window is wide, and the phone
    // never lets the lists go.
    const ph = await open(servers.main + '/?theme=light#environment', { w: 390, h: 1200 });
    try {
      await waitFor(ph, `!document.getElementById('env-empty').hidden`);
      await ph.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      const barPhone = await ph.ev(`(() => {
        const bar = document.getElementById('map-bar');
        const segs = [...bar.querySelectorAll('.seg')];
        return !bar.hidden && segs.length === 2 && segs.every((s) => s.hidden) && !document.getElementById('map-pause').hidden;
      })()`);
      const bothShown = await ph.ev(`!document.getElementById('env-cols').hidden && !document.getElementById('env-map').hidden`);
      check('the phone hides the drawing switches and keeps the pause', barPhone);
      check('the phone shows the picture above the lists', bothShown);
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
      await sleep(500);
      await ph.ev(`document.getElementById('form-drawing').click()`);
      await sleep(400);
      check(
        'the wide window shows the drawing it chose',
        await ph.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`)
      );
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 1200, deviceScaleFactor: 1, mobile: true });
      await sleep(500);
      check(
        'the narrow window shows the picture and the lists, without the switches',
        await ph.ev(`!document.getElementById('env-cols').hidden && !document.getElementById('env-map').hidden && [...document.getElementById('map-bar').querySelectorAll('.seg')].every((s) => s.hidden)`)
      );
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
      await sleep(500);
      check(
        'the drawing comes back when the window is wide',
        await ph.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`)
      );
    } finally {
      ph.close();
    }
  }
}

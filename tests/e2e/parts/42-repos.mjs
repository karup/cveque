// Part 42: the repo start screen. The words change with a repo line and back;
// nothing is asked before the press; the three progress texts; Stop; a repo
// that is not found and one with a limit never say "no known CVEs"; CVE ids and
// repos together; the last repos offered and forgotten; keyboard only; and the
// contrast of the buttons in light and dark, as in part 14. The three hosts are
// answered inside the test (mock/repos/), so no check touches the network.
// estimate: 60 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];

export default async function ({ open, check, servers }) {
  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  const repoHostsAsked = (pg) =>
    pg.requests.map((r) => r.url).filter((u) => REPO_HOSTS.some((h) => u.includes(h)));

  // --- the words change with a repo line and back -------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      const before = await pg.ev(`({ btn: document.getElementById('rank-btn').textContent, tip: !document.querySelector('.repo-tip').hidden, ask: !document.querySelector('.repo-ask').hidden })`);
      check('without a repo line the button ranks and the two lines are hidden', before.btn === 'Rank CVEs' && !before.tip && !before.ask, JSON.stringify(before));

      await setBox(pg, 'a/alpha');
      await sleep(300);
      const withRepo = await pg.ev(`({ btn: document.getElementById('rank-btn').textContent, tip: !document.querySelector('.repo-tip').hidden, ask: !document.querySelector('.repo-ask').hidden })`);
      check('a repo line changes the button and shows the two lines', withRepo.btn === 'Check 1 repo' && withRepo.tip && withRepo.ask, JSON.stringify(withRepo));

      await setBox(pg, 'a/alpha\nCVE-2021-44228');
      await sleep(300);
      const both = await pg.ev(`document.getElementById('rank-btn').textContent`);
      check('with a CVE id the button counts the repos and the CVEs', both === 'Check 1 repo and rank 1 CVE', both);

      await setBox(pg, '');
      await sleep(300);
      const back = await pg.ev(`({ btn: document.getElementById('rank-btn').textContent, tip: !document.querySelector('.repo-tip').hidden })`);
      check('clearing the box goes back to Rank CVEs and hides the lines', back.btn === 'Rank CVEs' && !back.tip, JSON.stringify(back));

      check('nothing is asked before the press', repoHostsAsked(pg).length === 0, repoHostsAsked(pg).join('|'));
    } finally {
      pg.close();
    }
  }

  // --- the three progress texts, then the answer ---------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg, { delayMs: 250 });
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      // watch every change of the progress line, so a step that ends fast is
      // still recorded
      await pg.ev(`(() => { const n = document.getElementById('repo-progress-text'); window.__pt = []; new MutationObserver(() => window.__pt.push(n.textContent)).observe(n, { childList: true, characterData: true, subtree: true }); })()`);
      await setBox(pg, 'a/alpha');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `!document.getElementById('results-screen').hidden`, 15000);
      await sleep(200);
      const texts = await pg.ev(`window.__pt`);
      check('the GitHub progress stands', texts.some((t) => /Asking GitHub: \d+ of \d+ repos/.test(t)), texts.join(' | '));
      check('the OSV progress stands', texts.some((t) => /Asking OSV: \d+ of \d+ packages/.test(t)), texts.join(' | '));
      check('the advisory progress stands', texts.some((t) => /Reading \d+ of \d+ advisories/.test(t)), texts.join(' | '));
      check('the repo CVE is ranked', await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length > 0`));
    } finally {
      pg.close();
    }
  }

  // --- Stop brings the box back and says Stopped ---------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg, { delayMs: 400 });
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha\nd/delta');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await sleep(500);
      await pg.ev(`document.getElementById('repo-stop').click()`);
      check('Stop is said once in the status', await waitFor(pg, `document.getElementById('status').textContent.includes('Stopped.')`));
      check('the box is back and the buttons rest no more', await waitFor(pg, `!document.getElementById('start-screen').hidden && document.getElementById('repo-progress').hidden && !document.getElementById('rank-btn').disabled && !document.getElementById('cve-text').readOnly`));
    } finally {
      pg.close();
    }
  }

  // --- a repo not found and one with a limit never say "no known CVEs" -----
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'b/beta\nc/gamma');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the results screen stands', await waitFor(pg, `!document.getElementById('results-screen').hidden`));
      const head = await pg.ev(`document.getElementById('headline').textContent`);
      const reasons = await pg.ev(`[...document.querySelectorAll('.repo-row')].map((r) => r.textContent).join(' | ')`);
      check('not everything checked, never a clean word', head.includes('Not everything could be checked') && !head.includes('No known CVEs'), head);
      check('the reasons are named below', /b\/beta.*GitHub does not show this repo/.test(reasons) && /c\/gamma.*Try again after \d/.test(reasons), reasons);
    } finally {
      pg.close();
    }
  }

  // --- the clean sentence when every repo is ok and no CVE -----------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'd/delta');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the clean headline stands', await waitFor(pg, `document.getElementById('headline').textContent.includes('No known CVEs in 1 repo')`));
    } finally {
      pg.close();
    }
  }

  // --- another text during and after a check --------------------------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 390, h: 844 });
    try {
      await answerRepos(pg, { delayMs: 400 });
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha\ngitlab.com/some/thing/else');
      await sleep(300);
      const odd = await pg.ev(`document.querySelector('.repo-unread').textContent`);
      check('a line that is no repo is named, not dropped', odd.includes('gitlab.com/some/thing/else'), odd);
      const wide = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('the repo start screen fits 390 px', wide <= 0, String(wide));
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await sleep(300);
      const during = await pg.ev(`({ ro: document.getElementById('cve-text').readOnly, focus: document.activeElement.id })`);
      check('during a check the box rests and the keyboard is on Stop', during.ro && during.focus === 'repo-stop', JSON.stringify(during));
      // a view opened meanwhile ends the check: its repos never reach that list
      await pg.ev(`window.__cpvExport.open(JSON.stringify({ format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ['CVE-2019-0708'] }))`);
      await waitFor(pg, `document.getElementById('view-ask') !== null`);
      await pg.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      check('an opened view ends a running check', await waitFor(pg, `document.getElementById('repo-progress').hidden && document.getElementById('rank-btn').textContent === 'Rank CVEs'`));
      await sleep(2000);
      const after = await pg.ev(`({ box: document.getElementById('cve-text').value, busy: document.getElementById('rank-btn').disabled, said: document.getElementById('status').textContent })`);
      check('the ended check says nothing later', after.box === 'CVE-2019-0708' && !after.busy && !/Checked 1 repo/.test(after.said), JSON.stringify(after));
    } finally {
      pg.close();
    }
  }

  // --- the last repos offered and forgotten --------------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `!document.getElementById('results-screen').hidden`);
      // back to the start screen, clear the box: the offer stands
      await pg.ev(`document.getElementById('edit-list-btn').click()`);
      await setBox(pg, '');
      await sleep(300);
      const offer = await pg.ev(`({ last: !document.querySelector('.repo-last').hidden, text: document.querySelector('.repo-last').textContent })`);
      check('the last repos are offered', offer.last && offer.text.includes('Use your last 1 repo'), JSON.stringify(offer));
      const beforeUse = repoHostsAsked(pg).length;
      await pg.ev(`[...document.querySelectorAll('.repo-last button')].find((b) => b.textContent.includes('Use your last')).click()`);
      await sleep(200);
      const filled = await pg.ev(`document.getElementById('cve-text').value`);
      check('using the last repos fills the box and asks nothing', filled === 'a/alpha' && repoHostsAsked(pg).length === beforeUse, filled + ' +' + (repoHostsAsked(pg).length - beforeUse));
      await setBox(pg, '');
      await sleep(300);
      await pg.ev(`[...document.querySelectorAll('.repo-last button')].find((b) => b.textContent.includes('Forget')).click()`);
      await sleep(200);
      const stored = await pg.ev(`localStorage.getItem('cveque-repos')`);
      const gone = await pg.ev(`document.querySelector('.repo-last').hidden`);
      check('forgetting clears the stored lines and the offer', stored === null && gone, String(stored));
    } finally {
      pg.close();
    }
  }

  // --- keyboard only -------------------------------------------------------
  for (const [name, key] of [['Space', { key: ' ', code: 'Space', windowsVirtualKeyCode: 32, text: ' ' }], ['Enter', { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' }]]) {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').focus()`);
      await pg.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key });
      await pg.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key, text: undefined });
      check(name + ' on the button asks', await waitFor(pg, `!document.getElementById('results-screen').hidden`));
    } finally {
      pg.close();
    }
  }

  // --- contrast in light and dark, as in part 14 ---------------------------
  const contrastSweep = (pg) =>
    pg.ev(`(() => {
      const nums = (s) => (s.match(/-?\\d+(\\.\\d+)?/g) || []).map(Number);
      const rel = (rgb) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]); };
      const bgOf = (node) => { let n = node; while (n && n !== document.documentElement) { const m = getComputedStyle(n).backgroundColor.match(/rgba?\\(([^)]+)\\)/); if (m) { const p = nums(m[1]); if (p.length >= 3 && (p.length < 4 || p[3] > 0.9)) return [p[0], p[1], p[2]]; } n = n.parentElement; } return [255, 255, 255]; };
      const out = [];
      for (const b of document.querySelectorAll('button')) {
        const r = b.getBoundingClientRect();
        if (!r.width || !r.height) continue;
        const cs = getComputedStyle(b);
        if (cs.visibility === 'hidden' || cs.display === 'none' || b.hidden) continue;
        if (!b.offsetParent) continue;
        const bg = bgOf(b);
        const fg = nums(cs.color);
        const l1 = rel(fg); const l2 = rel(bg);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        if (ratio < 4.5) out.push((b.className || b.tagName) + '=' + ratio.toFixed(2));
      }
      return out;
    })()`);
  for (const theme of ['light', 'dark']) {
    const pg = await open(servers.main + '/?theme=' + theme + '#list', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha');
      await sleep(300);
      const bad = await contrastSweep(pg);
      check('every button on the repo start screen keeps its contrast in ' + theme, bad.length === 0, bad.slice(0, 6).join(' | '));
    } finally {
      pg.close();
    }
  }
}

// Part 03: the states of the list: the two quick limit changes on the slow server, the error state with Retry, and the no-data state.
// estimate: 16 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // B1-2/C1: two quick limit changes in slow mode, with abort disabled, so
    // only the score gate can stop the late old answer
    const racer = await open(servers.slow + '/#list');
    try {
      await racer.ev(`AbortController.prototype.abort = () => {}`);
      await racer.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(racer, `document.querySelectorAll('#table-body tr.row').length > 0`);
      await racer.ev(`(()=>{const i=document.querySelector('#epss-thr');i.focus();i.value='90';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
      await sleep(700);
      await racer.ev(`(()=>{const i=document.querySelector('#epss-thr');i.value='70';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
      await sleep(2600);
      const label = await racer.ev(`document.querySelector('#results-plot .knob[data-axis=y]').textContent`);
      const p1 = await racer.ev(`document.querySelector('[data-group=P1] .n').textContent`);
      check('only the last limit answer shows', label === '70%' && p1 === '2', label + '/' + p1);
    } finally {
      racer.close();
    }
  }

  {
    // 11. error state with Retry
    const errPage = await open(servers.error + '/#list');
    try {
      await waitFor(errPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await errPage.ev(`document.querySelector('#banner-text').textContent`);
      const retryShown = await errPage.ev(`!document.querySelector('#banner-retry').hidden`);
      check('error state shows a banner', bannerText.startsWith('The data files could not be loaded'), bannerText);
      check('error state offers Retry', retryShown);
      // a failed load leaves no line: the bar went away at once
      const errBar = await errPage.ev(`(() => {
        const bar = document.querySelector('.cpv-loadbar');
        return bar ? bar.hidden : 'gone';
      })()`);
      check('the failed load leaves no line', errBar === true, String(errBar));
      await errPage.ev(`document.querySelector('#banner-retry').click()`);
      // the retry asks the data once more after a moment (the 500 and the one
      // more ask), so the error comes back a little later than it used to;
      // the wait is for the banner to stand again, not for a fixed sleep
      await waitFor(errPage, `!document.querySelector('#banner').hidden`, 8000);
      check('Retry keeps the error while the backend is down', (await errPage.ev(`!document.querySelector('#banner').hidden`)) === true);
    } finally {
      errPage.close();
    }
  }

  {
    // 12. no-data state
    const dataPage = await open(servers.noData + '/#list');
    try {
      await waitFor(dataPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await dataPage.ev(`document.querySelector('#banner-text').textContent`);
      // the local API has no "downloading" state: a set that is not there is a
      // network-style error, and the Retry is the way back
      check('no data shows the banner with the way back', bannerText.includes('The data files could not be loaded. Try again.'), bannerText);
    } finally {
      dataPage.close();
    }
  }
}

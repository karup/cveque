# CVEQue

The front end for the CVE prioritizer: three views. The first is the newest
CVEs, ranked, for everyone; the second is your environment — what you run,
which CVEs matter there, and how soon; and the third takes a list of CVE IDs
and shows them ranked on a severity/likelihood map and a sortable table.

Plain ES modules, no framework, no bundler, no npm packages.

## Screens

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens/results-dark-1360.webp">
  <img src="docs/screens/results-light-1360.webp" alt="The results screen: a headline with the number of exploited CVEs, a summary panel, a severity/likelihood map with quadrant labels, and a sortable table of CVEs" width="900">
</picture>

More screenshots live in `docs/screens/`: the start screen, a 620-CVE list and
the 390 px phone layout, each in both themes. The environment view is there
too — the empty page, the example company and one system opened, in both
themes at 1440 and 390 px. And the first page: its six views in both themes
at 1440, 390 and 360 px.

## The first page

`#latest`, the default route. The headline counts the CVEs of the period —
published, or added to CISA's list, inside it — with the period a select
inside it, and the line under it says what the period counts and the order:
"New, or newly seen in attacks, since 15 Dec. Attacked ones first, then the
most likely." A row whose CVE is older than the period and that CISA listed
inside it says so quietly: "seen in attacks since 16 Dec".

- The views: Ranked (every CVE a dot, severity by likelihood), the layouts
  the answer brings — SaaS, App, Company, Way in — and Dependencies (a flaw,
  its package, your app). The tabs name them; the hash carries the view and
  the period (`#latest/saas/year`) and Back works. Ranked starts on the week,
  the layouts on the year until someone chooses.
- The list beside a layout holds what the picture shows, counted in its
  heading ("In this picture 259"); the button beside it leads to the ranked
  view for the whole list. Pressing a place filters the list to its rows;
  pressing it again or "Show all places" ends that.
- "I run something like this" builds the environment from the starting
  drawing the layout brings, with the internet as its fixed first system; a
  layout without one has no button. When the environment already holds a
  drawing the page asks first: add to it, replace it (undo works), or cancel.
- The diamonds are the P1+ rows and the circles the P1, so red and orange
  never differ by colour alone; the legend under a layout carries its signs.
  A layout never changes a priority, it only arranges.

## The environment view

The header switches between the first page (`#latest`, the default),
`#environment` and `#list`. The priority leads: every finding carries the P1+
to P4 the lookup gave, and the rows, the counters and the groups all sort by
it. The environment can
only answer how likely a flaw is, so a system nobody reaches from outside
counts as not likely, which lowers it one step (P1 to P2, P3 to P4); P1+ never
changes and a priority never goes up. CISA's deadline stays as extra
information on each row, but it no longer decides the order.

The environment view is for what you run:

- Say what you run in the "Add a system" field (it searches the knowledge and
  the NVD product names), start with an example company, or open a
  docker-compose file or a saved environment.
- Each system gets a version field. The page asks the API which CVEs that
  version is affected by (`POST /lookup`) and groups them by system, most
  urgent first, each with its CISA deadline (BOD 26-04: 3 days, 14 days,
  60 days, or at the next upgrade).
- The counters above the columns filter the list; "Check by hand" holds the
  flaws the lookup is not sure about, never mixed into the sure counts.
- Open a system to see its connections, whether the internet reaches it and
  why (naming the system it is reached through), what would help (a firewall,
  a sign-in or a backup in front), and what the system does to the deadlines
  of the others.
- Each system is one line from 700 px: its icon, the name with the
  reachability small under it, the counts as coloured signs, the version field
  and a chevron, in fixed columns so every row lines up. "What to fix first"
  shows one group per system and three CVEs at a time.

The drawing stays in your browser: it is saved in `localStorage` under
`cveque-environment` and never sent. Only the product names and versions you
type go to the API, in the lookup request. "Save file" downloads it as JSON;
"Start again" clears it, and that can be undone. What was saved under the old
`cpv-` keys is still read, so a drawing or a setting survives the new name.

Product icons in `site/env-page/icons.js` come from Simple Icons
(<https://simpleicons.org>), CC0; the trademarks belong to their owners.

## The fix queue and the compare

`#queue` and `#compare`, both after an environment with a drawing; without one
each asks for it. The priority leads in both: the order, the signs and the
counters follow P1+ to P4, and the deadline is text that sorts inside a
priority, never a sign.

- The fix queue (`#queue`): one row per system to patch, the most urgent
  first. Each row names the update that repairs it and what it repairs, the
  deadline as words, the reason in a few words, and the CVEs with their
  priority signs. The line chooses how many systems you can patch and the
  page simulates what those updates take away ("Patch 2 systems: 4 of 17 P1+
  and P1 are gone, 13 are left."). "Done" sets the version through the
  environment and can be undone. "Copy as text" and "Download CSV" stay in
  the browser; the CSV guards against formulas.
- The compare (`#compare`): one point per finding on the two axes you choose
  (attack likelihood across, CVSS up by default), the priority sign on every
  point, the unknown values in a strip of their own with their count, and the
  deadline filter beside them. The keyboard walks the points, the Enter shows
  the detail. The plugin metrics of the axes come from `GET /sources` and the
  lookup's `metrics`; a metric a record does not know stays unknown.

## Taking a view with you

The Export menu sits in the same place in every view. "CSV of what you see"
downloads the rows of the current view, with their count, as UTF-8 with a BOM
so Excel shows the names; "Copy as text" puts the same rows on the clipboard;
and "Save view" writes one `cveque-view` file with the input and the view, not
the results. Opening that file, by the button or by dropping it anywhere,
brings the view back and asks first when something is there; it is judged with
the data of the day, and no request carries the file's content.

## Quick start

Works from a fresh clone on Windows, macOS and Linux. You need Node 22 or
newer; there is nothing to install, the repo has no dependencies.

### Look at it alone

    npm run dev

Open <http://127.0.0.1:5173>. The dev server serves `site/` and answers
`/api/*` from `mock/` with contract-shaped data, so no backend is needed.
Press "Try a sample" to rank nine CVEs.

### With real data

The API server is a separate project. Follow its quick start:
<https://github.com/karup/cve_prioritizer_serve>. With both repositories
checked out next to each other, this one command serves this folder:

    python -m cve_prioritizer_serve --site ../cve_prioritizer_view/site

For development against a running API, the dev server can proxy instead of
mock: `node dev.mjs --api=http://127.0.0.1:8765`.

## How ranking works

The API assigns every CVE a priority; the page only shows it, with the
API's reason for each row.

| Priority   | Meaning                                                        |
|------------|----------------------------------------------------------------|
| P1+        | Listed in the CISA KEV catalog: attackers are known to use it. |
| P1         | Severe and likely: CVSS and EPSS both at or above your limits. |
| P2         | Severe but unlikely: EPSS below your limit.                    |
| P3         | Likely but less severe: CVSS below your limit.                 |
| P4         | Below both of your limits.                                     |
| Unscored   | Not enough data to rank: check by hand.                        |

The limits are yours: CVSS from 6.0 and EPSS from 20% by default, changed on
the page by typing, by dragging the map's lines, or with the arrow keys.

## Options

Dev server (`node dev.mjs`):

| Flag            | Effect                                                      |
|-----------------|-------------------------------------------------------------|
| `--mock`        | answer `/api/*` from `mock/`, no backend needed             |
| `--mock=slow`   | mock with a delay, to see the loading state                 |
| `--mock=error`  | mock where every `/api` call fails                          |
| `--mock=no_data`| mock where the API says it has no data yet                  |
| `--port=N`      | listen on port N (default 5173)                             |
| `--api=URL`     | proxy `/api/*` to URL instead of mocking                    |

URL parameters: `?theme=light|dark` pins the colour scheme, `?sample` loads
the nine sample CVEs and ranks them straight away.

Tests: `CHROME_PATH` points the e2e run at a Chrome install; `E2E_ALLOW_SKIP=1`
lets `npm run e2e` pass without Chrome (CI does not set it, so a missing
Chrome fails there).

## Browsers

The end-to-end checks run in Chrome, and that is where the page is tested.
The layout's oldest requirement is CSS container queries, which means Chrome
and Edge 105+, Firefox 110+ and Safari 16+ (late 2022 and early 2023
releases). Older browsers still get the page and the table; the stacked
card layout for narrow screens and a few modern input states need the
versions above. Typed-limit error styling and the sort buttons carry
fallbacks, so they work without the newest features.

## Development notes

    site/index.html    the page skeleton; data only ever lands as text nodes
    site/styles.css    design tokens and layout, light and dark
    site/logic.js      pure functions: extract, sort, filter, CSV, chunking, gate
    site/api.js        the only file that calls fetch
    site/app.js        the list view's DOM code and the switch between views
    site/env/          the environment's brain: knowledge, graph, files,
                       judge, store — no DOM in any of them
    site/env-page/     the environment view's DOM: page, empty, systems,
                       fixes, files, the combobox and small helpers
    site/version-text.js  the one text of an update ("Update to X", "repairs
                       N of M", "later than X"), shared by the queue, the
                       map card and the fixes headline
    site/version-choice.js  the one in-row choice of a version, shared by the
                       queue's Done and the map card's Fix
    site/fonts/        Hanken Grotesk, with its OFL license text
    dev.mjs            dev server: static site/, proxy or mock /api/*, strict CSP
    mock/*.json        contract-shaped answers for the mock server
    tests/             unit tests (node --test) and the e2e run (Chrome, CDP)
    docs/              API contract, the screenshots, and docs/mocks/ with
                       the original design the page was built against

The API shape is documented in `docs/api-contract.md`. The mock server is
the one place that holds a copy of the priority ladder, so re-scoring with
new thresholds is visible; the page itself never computes a priority.

Tests:

    node --test tests/    unit tests, no browser needed
    npm run e2e           end-to-end checks in a real Chrome
    npm run shots         rewrites the screenshots in docs/screens/

The dev server sends a strict Content-Security-Policy; the page has no
inline scripts, styles or handlers.

## Data sources

- CVSS scores and severity: the NVD.
- EPSS scores: FIRST.
- KEV listings and due dates: CISA.

This product uses data from the NVD API but is not endorsed or certified by
the NVD.

## Privacy

Your files are read in this browser. CVE IDs, product names and versions are
sent to the server of this page to look them up; nothing is stored. The footer
says this in one sentence, from one constant (`site/privacy.js`), because it
changes when the lookup moves into the browser. The drawing itself stays in
`localStorage` (`cveque-environment`). The page keeps nothing else on your
machine except your three threshold values, in `localStorage`. There are no
cookies, no analytics and no third-party requests; the only external links are
the NVD links in the row details and the credit link in the footer, which you
click yourself.

## Licence and credit

BSD 3-Clause, see `LICENSE`. Built on CVE_Prioritizer by Mario Rojas Chinchilla
(BSD 3-Clause): <https://github.com/TURROKS/CVE_Prioritizer>. CVE is a
trademark of The MITRE Corporation. CVEQue is not affiliated with MITRE or the
CVE Program. The page font is Hanken
Grotesk, licensed under the SIL Open Font License; the license text is in
`site/fonts/OFL.txt`.

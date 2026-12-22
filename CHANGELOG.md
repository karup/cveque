# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The library search (`site/env/search.js`): equal, then the beginning of the
  whole text, then the beginning of a word, then one typing error; the name,
  the aliases, the tags and the id; the entities before the products unless a
  product's own name equals the query; then the order and the name. Every case
  of `mock/search_cases.json` is a test.
- The real entities and products (`mock/entities.json`, 51 entities, 155
  products) with their tags, aliases, order and icon paths, used by the
  environment, the dock and the search.
- The page: paste, drop or type a list of CVE IDs, ranked on a
  severity/likelihood map and a sortable table.
- Priorities P1+ to P4 and Unscored, with the API's reason for each row.
- Threshold controls for the CVSS and EPSS limits, with drag, arrow keys and
  typed values.
- Filters by priority group and by text, CSV and JSON export.
- Light and dark themes, phone layout, screen-reader announcements.
- A dev server with mock answers (`npm run dev`), unit tests and end-to-end
  checks in a real Chrome.
- The real request and answer of the example company as test data
  (`mock/lookup-example.json`, 13 systems, 865 CVEs), used in the end-to-end
  checks and the screenshots of the environment, the queue and the compare.
- The fix queue, rebuilt: one bar per row with the shares of the priorities
  and the counts with their signs, the headline that answers the position of
  the line, the line between the rows with a handle that drags over a hidden
  range, rows that open their CVEs, and a Done that asks the version you
  installed when the library only knows the fix is above a version.
- The compare, rebuilt: the headline that answers how many stand out, the list
  of first-page rows beside the picture, the priority filter in place of the
  deadline buttons, and the axes that name their ends.
- The Export menu, in the same place in every view: "CSV of what you see" with
  the count, "Copy as text", and "Save view". The CSV carries a BOM so Excel
  shows the names; the environment, queue, compare, list and latest each
  export what they show, and a "check by hand" row is in it with its reason.
- The view file (`cveque-view`): "Save view" writes one file with the input and
  the view, not the results; "Open a file" or dropping it brings it back, asks
  first when something is there, and is judged with the data of the day. No
  request carries the file's content.

### Changed

- The compare row gives its name 8 px from the logo: the icon sits in a 22 px
  column of its own, so the text never touches it. Measured in the end-to-end
  checks at every view.
- All five views start at the same outer margin: the left edge of the heading
  is 32 px at 1440 in Latest, Your environment, Fix queue, Compare and Your
  list, and 16 px on a phone. The end-to-end checks measure the five edges.
- The dock search shows everything the search returns, in its order and up to
  40: the entities first, then the products, so "waf" brings the Web filter and
  the products with that tag (Cloudflare, FortiWeb) after it. The names stand
  beside the icons with 8 px between them.
- The lookup results say what attackers can do, from the library's words for
  the first CWE number (`does`): "Attackers can …" in the compare, in the
  queue's opened row, and in the environment's CVE detail. An unknown number
  or no table gives no sentence.
- The queue leads with `near`, the best version that stays in the version line,
  when it repairs every P1+ and P1 that `update` repairs: the text is "Update
  to X / repairs N of M" with the other version quiet beside it, and Done
  offers both. The headline and the start count with the version that leads.
  Without `near`, nothing changes.
- The page never works out which CVE an update repairs. The library says it:
  every affected CVE carries `repaired_by` ({update, near}), and the queue,
  its headline, the start, the bars, the "no fix yet" line, the lead and the
  CSV count from that alone. An answer without `repaired_by` counts nothing as
  repaired and the row says "Update to X" without a number. The version
  comparison is gone from the queue.
- `update` and `near` carry `maybe`, the CVEs the data cannot say for: the row
  reads "repairs 1 of 37, 35 to check by hand".
- A system whose version the data does not recognise (`version_form: "unknown"`)
  says so, with an example and where to find it, offers a field to correct it,
  and never a tick: "This version does not look like the ones in the data."
- The add-a-system box groups its results: our own first, then "From NVD" with
  the number of CVEs, then "Add '…' without a product". It says why an entry
  was found when it is not the name ("Sign-in (IAM), okta"), and a product the
  library has no NVD name for is "not looked up" instead of being asked for.
- A system can carry the reader's own tags (up to 8): saved in the file, shown
  on its row, filterable in "What you run", never sent anywhere, and with no
  influence on the priority.

- The first page says what its period counts: the line under the headline
  names the first day of the period, and a row whose CVE is older than the
  period but that CISA listed inside it says so quietly ("seen in attacks
  since 16 Dec").
- The list beside a layout holds the picture, counted in its heading
  ("In this picture 259"), with the whole list at a button beside it; the
  foot sentence that counted what the picture does not show is gone.
- "I run something like this" uses the starting drawing the layout brings
  (its systems and uses, the internet fixed first); a layout without one has
  no button, and an environment that already holds a drawing is asked first:
  add to it, replace it (undo works), or cancel.
- The first page writes the year with a day that is not in the data's year
  ("since 22 Dec 2025"), and a row shows what attackers can do and, when CISA
  listed an old CVE inside the period, when it was attacked, in one line.
- The header at 390 carries one icon, and the links keep their own row and
  scroll sideways, the current one scrolled into view.
- The queue headline counts the attacked CVEs and says "G of Total" unless
  every one is repaired; the systems whose attacked CVEs have no fix join the
  second line as links that open the row.
- The dock lists the entities before the products, each by name, and every
  entry shows the icon path of its entity or of its role, never an empty
  square.
- The chance is told by one function everywhere, so a CVE never says 100% in
  one view and 99% in another; over 99.5% reads "over 99%".

### Fixed

- The legend under the layouts carries its signs again: the entries are flex
  boxes, so the diamond and the circle get their place and their colour.
- The phone header carries the icon below 480 px in every colour scheme, and
  the icon has a size of its own.
- The foot buttons of a layout keep their padding on both sides: they no
  longer shrink in the flex row.
- A package name that stands for more than one package carries its group in
  front, is cut in the middle when too long, and the whole name sits on the
  hover and on the focus.
- The fix queue (`#queue`): one row per system to patch, the most urgent
  first, with the update that repairs it, the deadline as text, the priority
  signs, the Done with its undo, the simulation line, and the Copy as text
  and CSV that stay in the browser.
- The Compare (`#compare`): one point per finding on two chosen axes, the
  priority signs on every point, the unknown values in a strip of their own,
  the deadline filter, the keyboard walk, and the detail on the click or the
  Enter. The plugin metrics of the axes come from GET /sources.
- The header order: Latest, Your environment, Fix queue, Compare, Your list,
  reachable at 390 without sideways page scroll.
- The dependencies view says "no package named" in quiet text for a flaw whose
  data names no package, instead of leaving the package column empty.
- No long dash is left in the page texts of `site/`; a test watches for it.

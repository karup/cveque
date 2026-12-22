# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

## Unreleased: the seven corrections, the repaired_by rule and the export, 2026-12-22

Maintainer check: 260 unit tests pass, the end-to-end checks pass (including
saving a view, starting again and opening the file — the same screen back, and
no request carrying the file), the performance harness holds 60 fps with 40
systems and about 1,500 findings, and the shots were looked at in light and
dark at 1440 and 390.

| Severity | Finding | Result |
|---|---|---|
| High | The queue counted a CVE as repaired by working it out from versions, and the library's rule was wrong | Fixed: the page never works it out; the library says `repaired_by` per CVE, and the queue, its headline, the start, the bars, the "no fix yet", the lead and the CSV count from that alone; an answer without it counts nothing and says "Update to X" without a number |
| High | The compare name touched the logo, and the five views did not share one outer margin | Fixed: the icon sits in its own 22 px column (gap measured 8), and the heading starts at 32 px in all five views at 1440 (16 on a phone); the e2e measures both |
| Medium | The dock search showed only the first hit, and the lookup results did not say what attackers can do | Fixed: the dock shows everything the search returns in its order (entities then products), and "Attackers can …" comes from the library's `does` in the compare, the queue's opened row and the environment detail |
| Medium | The add-a-system box had no groups and no reason, and a product without a CPE was asked for | Fixed: the box groups ours, "From NVD" with the CVE count, and "Add … without a product"; it says why an entry was found; a product the library cannot look up is "not looked up" |
| Medium | A system could not carry the reader's own tags, and a check-by-hand-only system looked clean | Fixed: up to 8 own tags, saved in the file, shown on the row and filterable; the clean look needs nothing affected and the number to check by hand said beside it |
| Medium | The version the data does not recognise was judged like any other | Fixed: `version_form: "unknown"` says so with an example and where to find it, offers a field to correct it, and never a tick |
| Medium | There was no way to take a view with you | Fixed: the Export menu in every view (CSV with the count, copy as text, save view) and the `cveque-view` file, opened by button or drop, asked first and undone, with no request carrying it |

An independent review (product, security, code) is still due before a release.

## Unreleased: the layouts of the first page and the name CVEQue, 2026-12-22

Maintainer check: 225 unit tests pass in a separate run, all six views opened on the real data (124,803 CVEs of the year) at 1440 and 390 pixels, light and dark, without console errors or sideways scroll. What was saved under the old name still opens.

| Severity | Finding | Result |
|---|---|---|
| Medium | The page says "new CVEs this week" but also counts older ones that were added to CISA's list this week, without saying so | Fixed: the line under the headline names the period ("New, or newly seen in attacks, since 15 Dec. Attacked ones first, then the most likely."), and a row whose CVE is older than the period and that CISA listed inside it says so quietly ("seen in attacks since 16 Dec"); the e2e checks both |
| Medium | "I run something like this" connects every place straight to the internet | Fixed: each layout brings a starting drawing (its systems and uses, the internet fixed first) and the page uses it and nothing else; a layout without one has no button; an environment that already holds a drawing is asked first, with "Add to mine", "Replace" (undo works) and "Cancel"; the e2e checks the question, Replace and the undo |
| Medium | The legend under the layouts has no signs | Fixed: the legend entries are flex boxes, so the diamond and the circle get their place beside their words; the e2e measures the sign's width, height and colour against the page |
| Low | The list beside a layout does not follow the picture; no icon in the header on phones | Fixed: the list holds the picture, counted in its heading ("In this picture 259"), with the whole list at a button beside it and the pressed place as before; the header carries the icon below 480 px in every colour scheme; the e2e checks both |

An independent review (product, security, code) is still due before a release.

## Unreleased: the fix queue and the compare, 2026-12-22

Maintainer check: 237 unit tests pass, the end-to-end checks pass, the
performance harness holds 60 fps with 40 systems and about a thousand
findings. The queue and the compare were looked at in light and dark at
1440 and 390 pixels, without console errors or sideways scroll.

| Severity | Finding | Result |
|---|---|---|
| Medium | The compare's deadline axis read the days of the lookup result, which the record does not carry | Fixed: the deadline comes from the finding, and the axis follows it |
| Medium | The queue and compare sections stayed visible in the other views and pushed the map down | Fixed: the sections are hidden until their view opens |
| Low | The five header links wrapped to two rows on the phone and broke the first page's headline break | Fixed: the links shrink on phones and stay on one row, 40 px high |
| Low | The Done button of the queue showed no undo on the environment page | Fixed: the effect line names the change ("Log4j set to 2.24.3") and the Undo sits beside it; the e2e checks both |

An independent review (product, security, code) is still due before a release.

## Unreleased: the queue and the compare on real data, 2026-12-22

Maintainer check: 241 unit tests pass, the end-to-end checks pass with the real
request and answer of the example company (13 systems, 865 CVEs), and the
performance harness holds 60 fps with 40 systems and about 1,500 findings. The
queue and the compare were looked at against the target pictures in light and
dark at 1440 and 390 pixels.

| Severity | Finding | Result |
|---|---|---|
| High | The queue drew one element per CVE, so 350 dots ran across the page and squeezed the text | Fixed: one bar per row with the shares of the priorities and the counts with their signs below; a click opens the CVEs |
| High | The headline was a question and the line started at zero | Fixed: the headline is the answer for the line, the start is the smallest number that removes every repairable attacked CVE, and what no update repairs is said below and never counted |
| High | The line was a browser slider on top | Fixed: the line sits between the rows, the chosen rows lie in one panel, the handle drags over a hidden range, the focus shows on the handle |
| Medium | The rows repeated the same deadline and reason | Fixed: each row carries only the name, version, triage, update, repairs and the bar; the CISA date and reason sit in the tooltip and the opened row |
| Medium | The library can say the fix is above a version | Fixed: `update.later_than` reads "Update to later than X" in the queue and the environment, and Done asks the version you installed |
| Medium | The compare headline was a question and the list was a flat text line | Fixed: the headline answers how many stand out, the list shows first-page rows beside the picture with Show more, and the priority filter replaces the deadline buttons |
| Medium | The first page said "since 22 Dec" for the year and hid what attackers can do | Fixed: the year is written with a day outside the data's year, and a row shows both |
| Low | The header showed the logo and the icon at 390 in dark and the links wrapped | Fixed: one icon, and the links scroll in their own row with the current one in view |
| Low | Three dependencies flaws had no package line | Fixed: "no package named" in quiet text |

An independent review (product, security, code) is still due before a release.

### Maintainer check of the queue and the compare

241 unit tests pass in a separate run. All views were opened on the real data with the example company (13 systems, 865 CVEs) at 1440 and 390 pixels, light and dark: no console errors, no sideways scroll.

| Severity | Finding | Result |
|---|---|---|
| Medium | The queue says "all 12 attacked CVEs are gone" while 2 more have no fix | Fixed: "all" only when every attacked CVE is repaired, else "12 of 14"; the systems with no fix join the second line as links that open the row |
| Low | The rows of the queue are so tall that the line is not on the first screen | Fixed: name and update stand beside each other from 1000 px and a row is about 74 px, so the line is on the first screen for the example company |
| Low | The list beside the compare does not say what attackers can do; 100% there, 99% on the first page | Fixed: the second text line is "Attackers can …" and the chance goes through the one shared function, so over 99.5% reads "over 99%" everywhere |

## 0.1.0, 2026-12-21

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | CVSS, EPSS and KEV were not explained anywhere on the page | Fixed: "What do CVSS, EPSS and KEV mean?" under both maps |
| Low | More than 100 unreadable IDs disappeared without a count | Fixed: the total is shown |
| Low | Vendor and product names in odd case | Fixed: names from the KEV entry where there is one |
| Low | The description in an open row was squeezed into one column | Fixed |
| Low | Export buttons wrapped unevenly on phones | Fixed |
| Low | The header has no GitHub link, the percent sign sits beside its field | Accepted: differs from the first design on purpose, the project link is in the footer |
| Low | The "not recognised" line shows on both screens | Accepted: each screen has to make sense alone |
| Low | CSV holds the raw product names (`Windows_7`) | Accepted: an export keeps the source values |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The development server answered any Host header | Fixed: 403 unless the host is this machine |
| Low | Answers passed on by the development server missed two headers in the review's reading | No change: they were already sent, a test now covers it |

Tried without a finding: markup and script in every API field, path tricks, bodies over 1 MiB. In a full session the page
asked only its own server for anything. The one way out is a link the user clicks (NVD, or the project link in the footer).

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The browser tests passed silently when Chrome was missing | Fixed: they fail unless skipping is asked for |
| Medium | Late answers, paging and exports had no browser test | Fixed |
| Medium | No test noticed when the guard against late answers was removed | Fixed: tested alone, without the request being cancelled |
| Low | No test noticed a broken file-slice join or a changed EPSS scale | Fixed: both are plain functions with unit tests |
| Low | Filter and page changes were not announced to screen readers, one `aria-controls` pointed nowhere | Fixed |
| Low | The mock used another error code for wrong methods than the contract | Fixed |
| Low | README left out the footer link and `docs/mocks`, `package.json` had no Node version | Fixed |

### Checks

- 68 unit tests and 67 browser checks pass on Windows with Node 24 and Chrome. Linux, macOS and Node 22 run in CI only and have not run yet.
- Used with the real API and data: 9 CVEs, and 25,001 CVEs ranked in under 2 seconds on the maintainer's machine.
- Not tested in Firefox or Safari.

## Environment model (`site/env/`, no screen yet)

Maintainer review of the code. Product and security reviews follow with the screen.

| Severity | Finding | Result |
|---|---|---|
| High | Counting dependents followed every path: three times slower per layer, a file with about 60 systems would freeze the page | Fixed: each system once; 200 systems and 5,000 findings are judged in under 200 ms in five kinds of layered drawings |
| Medium | A row missing in the deadline table gave "at the next upgrade", the least urgent answer | Fixed: an incomplete table is refused when it is read |
| Medium | Image tags went on as versions (`1.25-alpine`), so no lookup would match | Fixed: the version part only; a release candidate stays marked, a date is no version |
| Medium | A compose file had no limits | Fixed: the same limits as a saved environment |
| Low | Two versions of a distribution became one system | Fixed |
| Low | "What would help" offered things that change nothing | Fixed: left out |
| Low | Removing a guard that stood before several systems connects its users to all of them | Accepted: a limit of the drawing, named in the code |

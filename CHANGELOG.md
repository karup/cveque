# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The page: paste, drop or type a list of CVE IDs, ranked on a
  severity/likelihood map and a sortable table.
- Priorities P1+ to P4 and Unscored, with the API's reason for each row.
- Threshold controls for the CVSS and EPSS limits, with drag, arrow keys and
  typed values.
- Filters by priority group and by text, CSV and JSON export.
- Light and dark themes, phone layout, screen-reader announcements.
- A dev server with mock answers (`npm run dev`), unit tests and end-to-end
  checks in a real Chrome.

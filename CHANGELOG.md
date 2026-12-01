# Changelog

All notable changes to this project are documented here (Keep a Changelog, SemVer).

## [2.0.0] - 2026-12-01
### Added
- Modular rewrite: core / models / data / scanner / monitor / reporters / ui / cli.
- Network scanner: TCP+UDP, banners, external CVE DB, safe active probes, SARIF/HTML/JSON.
- System monitor: live TUI pages, history (SQLite), graphs, alerts, sensors, net tools.
- Three modes (Core/Tactical/Strategic), TOML config, interactive selection.
- Web report server + live dashboard; speedtest/geo/traceroute/ports commands.
- Tests (pytest), CI (GitHub Actions), pyproject packaging, MIT license.
### Changed
- Russian UI with icons; stable fixed-width layout; hide unavailable (no-root) metrics.

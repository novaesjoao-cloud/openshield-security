# Changelog

All notable changes to OpenShield are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/);
versioning follows [Semantic Versioning](https://semver.org/).

## [0.5.0] — 2026-12-13

### Added
- Severity levels (`critical`/`high`/`medium`/`low`) and stable rule
  IDs (`OS001`–`OS014`, `OS100`) on every finding
- 8 new rules: SameSite, CSRF cookie, CORS (both forms), SSL redirect,
  HSTS, X-Frame-Options, nosniff
- Weak/default credential detection (critical) and placeholder
  awareness (`<your-key>`, `${VAR}`, empty values are ignored)
- SARIF 2.1.0 output for GitHub code scanning (`--format sarif`)
- Multiple files and recursive directory scanning
- `--fail-on <severity>` CI threshold, `--output` report file,
  colored terminal output (`--no-color` / `NO_COLOR` respected)
- 5 new sensitive fields (AWS, JWT, encryption, SMTP…)
- Professional README (EN + pt-BR), banner/terminal artwork,
  rule catalog, issue/PR templates, `pyproject.toml` packaging
- 11 new tests (32 total)

### Changed
- JSON report now includes `summary` counts and per-finding
  `rule_id`/`severity`/`title`/`file` (legacy `rule` field kept)

## [0.4.0]

- 6 configuration rules, 8 sensitive-field checks
- JSON reports, optional pip-audit dependency auditing
- 21 automated tests, GitHub Actions CI

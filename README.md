<p align="center">
  <img src="assets/banner.svg" alt="OpenShield Security — defensive security toolkit" width="100%">
</p>

<p align="center">
  <a href="https://github.com/novaesjoao-cloud/openshield-security/actions/workflows/tests.yml"><img src="https://github.com/novaesjoao-cloud/openshield-security/actions/workflows/tests.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/version-0.5.0-2dd4bf" alt="Version 0.5.0">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/tests-32%20passing-brightgreen" alt="32 tests passing">
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License">
  <a href="README.pt-BR.md"><img src="https://img.shields.io/badge/docs-pt--BR-yellow" alt="Docs em português"></a>
</p>

<p align="center">
  <strong>Catch the insecure config before production catches you.</strong><br>
  OpenShield scans your configuration files for dangerous settings,
  exposed secrets, and vulnerable dependencies — 100% locally, with
  severity levels, CI-ready exit codes, and SARIF reports for GitHub
  code scanning.
</p>

<p align="center">
  <img src="assets/terminal.svg" alt="OpenShield scanning a demo config and reporting 9 findings" width="820">
</p>

---

## Why OpenShield?

Most production incidents don't start with a zero-day. They start with
`DEBUG=True`, a wildcard host, a cookie without `Secure`, or a secret
committed to git. OpenShield is the five-minute check that catches
exactly that class of mistake — before deploy, in CI, on every pull
request.

| | OpenShield |
| --- | --- |
| 🔒 **Privacy** | Runs 100% offline. Secret values are **never** printed, stored, or transmitted |
| 🎯 **Severity levels** | `critical` / `high` / `medium` / `low`, with stable rule IDs (`OS001`…) |
| 🚦 **CI gate** | `--fail-on high` fails the build only on what matters |
| 📊 **Reports** | Human text (colored), JSON, and **SARIF** for GitHub code scanning |
| 📦 **Dependencies** | Zero. Pure Python 3.11+ standard library |
| 🧪 **Tested** | 32 automated tests, CI on Python 3.11 / 3.12 / 3.13 |

## Quickstart

```bash
git clone https://github.com/novaesjoao-cloud/openshield-security.git
cd openshield-security

# Scan the demo config (fictional values, real findings)
python openshield.py examples/demo.env

# Scan your own project — file, several files, or a whole directory
python openshield.py .env.production
python openshield.py ./config --format json --output report.json
```

<details>
<summary><strong>📋 Example output</strong></summary>

```text
OpenShield v0.5.0
--------------------------------------------------------
[HIGH] examples/demo.env:6: DEBUG (OS001) — Debug mode enabled
  Recommendation: Disable debug mode in production.
[MEDIUM] examples/demo.env:7: APP_ENV (OS002) — Non-production environment
  Recommendation: Use a production environment (APP_ENV=production).
[HIGH] examples/demo.env:9: SESSION_COOKIE_SECURE (OS003) — Session cookie without Secure flag
  Recommendation: Enable secure session cookies so they only travel over HTTPS.
[HIGH] examples/demo.env:12: ALLOWED_HOSTS (OS007) — Wildcard allowed hosts
  Recommendation: Restrict allowed hosts to your real domains.
[HIGH] examples/demo.env:16: SECRET_KEY (OS100) — Sensitive field in configuration
  Recommendation: Review sensitive configuration. Avoid committing
  credentials to version control; use a secret manager.
--------------------------------------------------------
Findings: 9 (7 high, 2 medium)
```

Exit code is `1` when findings meet the `--fail-on` threshold
(default: any finding), `0` when clean, `2` on usage/IO errors.

</details>

## Use it in CI

<details open>
<summary><strong>GitHub Actions — fail the build on high/critical</strong></summary>

```yaml
- name: Scan configuration with OpenShield
  run: |
    git clone --depth 1 https://github.com/novaesjoao-cloud/openshield-security.git /tmp/openshield
    python /tmp/openshield/openshield.py .env.example --fail-on high
```

</details>

<details>
<summary><strong>GitHub code scanning — SARIF upload</strong></summary>

```yaml
- name: OpenShield SARIF report
  run: python openshield.py . --format sarif --output openshield.sarif --fail-on critical
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: openshield.sarif
```

Findings then appear in your repository's **Security → Code scanning**
tab, annotated on the exact config lines.

</details>

## What it checks

14 configuration rules + 12 sensitive-field checks. Highlights:

| Rule | Severity | Catches |
| --- | --- | --- |
| `OS001` | 🔴 high | `DEBUG=True` in production |
| `OS003` | 🔴 high | Session cookie without `Secure` |
| `OS007` | 🔴 high | `ALLOWED_HOSTS=*` |
| `OS008` | 🔴 high | CORS allowing every origin |
| `OS010` | 🔴 high | TLS verification disabled (`SSL_VERIFY=False`) |
| `OS005` | 🟠 medium | `SameSite=None` session cookies |
| `OS013` | 🟠 medium | Clickjacking protection disabled |
| `OS100` | 🔴 high / 🟣 critical | Secrets in config — **critical** when weak/default (`admin`, `changeme`, …) |

Full catalog with rationale and fixes: **[docs/RULES.md](docs/RULES.md)**.
Placeholders (`<your-key>`, `${API_KEY}`, empty values) are ignored, so
`.env.example` files don't cry wolf.

## Dependency auditing

```bash
python -m pip install pip-audit
python audit_dependencies.py requirements.txt
```

Checks pinned dependencies against known vulnerability databases
(requires internet; use a trusted, pinned requirements file).

## How it works

```mermaid
flowchart LR
    A[📄 .env / config files] --> B[OpenShield parser]
    B --> C{14 rules +<br/>12 sensitive fields}
    C --> D[🎯 Findings<br/>severity + rule ID]
    D --> E[🖥️ Terminal]
    D --> F[📊 JSON]
    D --> G[🛡️ SARIF → GitHub<br/>code scanning]
    D --> H[🚦 CI exit code]
```

Parsing is line-based and defensive: comments, `export` prefixes,
quoted values, and inline comments are handled; values are compared
in memory only and never leave the process.

## Privacy & limitations

- ✅ Configuration analysis runs **locally**; nothing is transmitted
- ✅ Sensitive values are omitted from every report format
- ⚠️ Findings are heuristics — false positives are possible, and a
  clean scan is not a guarantee of security
- ⚠️ OpenShield is for **authorized, defensive** use on your own projects

## Roadmap

- [x] Severity levels + stable rule IDs
- [x] SARIF reports for GitHub code scanning
- [x] Directory scanning + CI thresholds (`--fail-on`)
- [ ] YAML / TOML / JSON configuration support
- [ ] HTML report
- [ ] `pip install openshield` on PyPI
- [ ] Custom rule packs (Django, Flask, Laravel, Rails presets)
- [ ] Pre-commit hook

## Contributing

Contributions are welcome — new rules, framework presets, translations,
and tests especially. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).

```bash
python -m unittest discover -s tests -v   # 32 tests, no install needed
```

## License

[MIT](LICENSE) © João Novaes ([@novaesjoao-cloud](https://github.com/novaesjoao-cloud))

<p align="center"><sub>Built in Brazil 🇧🇷 · <a href="README.pt-BR.md">Leia em português</a></sub></p>

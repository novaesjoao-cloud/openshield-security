# Rule catalog

Every finding carries a stable rule ID, a severity, and a fix. IDs never
change meaning between releases, so you can allowlist or track them in
CI and SARIF dashboards safely.

## Configuration rules

| ID | Key | Unsafe values | Severity | Why it matters |
| --- | --- | --- | --- | --- |
| OS001 | `DEBUG` | true/1/yes/on | 🔴 high | Debug pages leak stack traces, settings, and sometimes a console |
| OS002 | `APP_ENV` | development/dev/local | 🟠 medium | Dev mode often enables verbose errors and weak defaults |
| OS003 | `SESSION_COOKIE_SECURE` | false/0/no/off | 🔴 high | Session cookie can travel over plain HTTP and be stolen |
| OS004 | `SESSION_COOKIE_HTTPONLY` | false/0/no/off | 🟠 medium | JavaScript (XSS) can read the session cookie |
| OS005 | `SESSION_COOKIE_SAMESITE` | none | 🟠 medium | Cross-site requests carry the session (CSRF surface) |
| OS006 | `CSRF_COOKIE_SECURE` | false/0/no/off | 🟠 medium | CSRF token cookie exposed over HTTP |
| OS007 | `ALLOWED_HOSTS` | `*` | 🔴 high | Host-header attacks, cache poisoning, password-reset poisoning |
| OS008 | `CORS_ALLOW_ALL_ORIGINS` | true/1/yes/on | 🔴 high | Any website can call your API from a victim's browser |
| OS009 | `CORS_ALLOWED_ORIGINS` | `*` | 🔴 high | Same as OS008, wildcard form |
| OS010 | `SSL_VERIFY` | false/0/no/off | 🔴 high | TLS without certificate verification = silent MITM |
| OS011 | `SECURE_SSL_REDIRECT` | false/0/no/off | 🟠 medium | Users can land (and stay) on plain HTTP |
| OS012 | `SECURE_HSTS_SECONDS` | `0` | 🔵 low | Browsers won't enforce HTTPS on repeat visits |
| OS013 | `X_FRAME_OPTIONS` | allowall | 🟠 medium | Clickjacking: your pages framed by attackers |
| OS014 | `SECURE_CONTENT_TYPE_NOSNIFF` | false/0/no/off | 🔵 low | MIME-sniffing can turn uploads into executed content |

## Sensitive fields (OS100)

Flagged when a real-looking value is present for: `API_KEY`,
`SECRET_KEY`, `ACCESS_TOKEN`, `DATABASE_PASSWORD`, `PRIVATE_KEY`,
`CLIENT_SECRET`, `PASSWORD`, `AUTH_TOKEN`, `AWS_SECRET_ACCESS_KEY`,
`JWT_SECRET`, `ENCRYPTION_KEY`, `SMTP_PASSWORD`.

- Severity **🔴 high** normally; **🟣 critical** when the value looks
  weak/default (`admin`, `password`, `changeme`, `123456`, shorter than
  8 characters, …).
- Placeholders are ignored: empty values, `<your-key>`, `${VAR}`
  references, `your-…` examples. Your `.env.example` stays clean.
- The value itself never appears in any output.

## Exit codes & thresholds

| Exit | Meaning |
| --- | --- |
| `0` | No findings at or above `--fail-on` (default: any finding) |
| `1` | Findings at or above the threshold — fail the CI job |
| `2` | Usage or file-read error |

```bash
python openshield.py .env --fail-on high   # only high/critical break CI
```

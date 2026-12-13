#!/usr/bin/env python3
"""OpenShield — defensive security configuration scanner.

Scans local configuration files (``.env`` style) for insecure settings
and sensitive fields, entirely offline. Sensitive values are never
printed, stored, or transmitted: findings contain only the line number,
the key name, a severity, and a recommendation.

Examples
--------
    python openshield.py .env
    python openshield.py .env.production --format json
    python openshield.py ./config --format sarif --output report.sarif
    python openshield.py .env --fail-on high   # CI gate

Exit codes: 0 = no findings at/above the fail threshold,
1 = findings at/above the threshold, 2 = usage/IO error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "0.5.0"

SEVERITIES = ("low", "medium", "high", "critical")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    key: str
    unsafe_values: frozenset
    severity: str
    title: str
    recommendation: str


def _rule(rule_id, key, unsafe, severity, title, recommendation):
    return Rule(rule_id, key, frozenset(unsafe), severity, title, recommendation)


_FALSEY = {"false", "0", "no", "off"}
_TRUTHY = {"true", "1", "yes", "on"}

RULE_LIST = [
    _rule("OS001", "DEBUG", _TRUTHY, "high", "Debug mode enabled",
          "Disable debug mode in production."),
    _rule("OS002", "APP_ENV", {"development", "dev", "local"}, "medium",
          "Non-production environment",
          "Use a production environment (APP_ENV=production)."),
    _rule("OS003", "SESSION_COOKIE_SECURE", _FALSEY, "high",
          "Session cookie without Secure flag",
          "Enable secure session cookies so they only travel over HTTPS."),
    _rule("OS004", "SESSION_COOKIE_HTTPONLY", _FALSEY, "medium",
          "Session cookie without HttpOnly flag",
          "Enable HttpOnly session cookies to block JavaScript access."),
    _rule("OS005", "SESSION_COOKIE_SAMESITE", {"none"}, "medium",
          "Session cookie SameSite=None",
          "Set SameSite=Lax or Strict unless cross-site cookies are required."),
    _rule("OS006", "CSRF_COOKIE_SECURE", _FALSEY, "medium",
          "CSRF cookie without Secure flag",
          "Enable the Secure flag on the CSRF cookie."),
    _rule("OS007", "ALLOWED_HOSTS", {"*"}, "high", "Wildcard allowed hosts",
          "Restrict allowed hosts to your real domains."),
    _rule("OS008", "CORS_ALLOW_ALL_ORIGINS", _TRUTHY, "high",
          "CORS allows every origin",
          "Restrict CORS to trusted origins instead of allowing all."),
    _rule("OS009", "CORS_ALLOWED_ORIGINS", {"*"}, "high",
          "CORS wildcard origin",
          "List explicit trusted origins instead of '*'."),
    _rule("OS010", "SSL_VERIFY", _FALSEY, "high",
          "TLS certificate verification disabled",
          "Enable SSL certificate verification."),
    _rule("OS011", "SECURE_SSL_REDIRECT", _FALSEY, "medium",
          "HTTP is not redirected to HTTPS",
          "Redirect all HTTP traffic to HTTPS."),
    _rule("OS012", "SECURE_HSTS_SECONDS", {"0"}, "low", "HSTS disabled",
          "Enable HSTS (e.g. SECURE_HSTS_SECONDS=31536000)."),
    _rule("OS013", "X_FRAME_OPTIONS", {"allowall", "allow-all"}, "medium",
          "Clickjacking protection disabled",
          "Set X-Frame-Options to DENY or SAMEORIGIN."),
    _rule("OS014", "SECURE_CONTENT_TYPE_NOSNIFF", _FALSEY, "low",
          "MIME-sniffing protection disabled",
          "Enable X-Content-Type-Options: nosniff."),
]

RULES = {rule.key: rule for rule in RULE_LIST}

SENSITIVE_FIELDS = {
    "API_KEY", "SECRET_KEY", "ACCESS_TOKEN", "DATABASE_PASSWORD",
    "PRIVATE_KEY", "CLIENT_SECRET", "PASSWORD", "AUTH_TOKEN",
    "AWS_SECRET_ACCESS_KEY", "JWT_SECRET", "ENCRYPTION_KEY",
    "SMTP_PASSWORD",
}

_PLACEHOLDERS = {
    "", "example", "your-key-here", "your_key_here", "xxx", "xxxx",
    "todo", "none", "null", "redacted",
}
_WEAK_VALUES = {
    "password", "123456", "12345678", "admin", "secret", "changeme",
    "default", "letmein", "qwerty", "test", "demo",
}


@dataclass(frozen=True)
class Finding:
    line: int
    key: str
    rule_id: str
    severity: str
    title: str
    recommendation: str
    file: str = ""

    def as_tuple(self):
        """Backward-compatible (line, key, recommendation) form."""
        return (self.line, self.key, self.recommendation)


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    return (
        lowered in _PLACEHOLDERS
        or (lowered.startswith("<") and lowered.endswith(">"))
        or lowered.startswith("${")
        or lowered.startswith("your-")
        or lowered.startswith("your_")
    )


def _parse_line(raw: str):
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    if line.lower().startswith("export "):
        line = line[7:].lstrip()
    if "=" not in line:
        return None
    key, value = line.split("=", 1)
    key = key.strip().upper()
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    elif " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return key, value


def scan_config_detailed(path) -> list:
    """Scan one file and return a list of Finding objects."""
    path = Path(path)
    findings = []
    content = path.read_text(encoding="utf-8")

    for number, raw in enumerate(content.splitlines(), start=1):
        parsed = _parse_line(raw)
        if parsed is None:
            continue
        key, value = parsed
        lowered = value.lower()

        if key in SENSITIVE_FIELDS and not _is_placeholder(value):
            weak = lowered in _WEAK_VALUES or len(value) < 8
            findings.append(Finding(
                line=number, key=key, rule_id="OS100",
                severity="critical" if weak else "high",
                title="Weak credential in configuration" if weak
                      else "Sensitive field in configuration",
                recommendation=(
                    "This looks like a weak/default credential. Rotate it "
                    "and load secrets from a secret manager or the "
                    "environment, never from version control."
                    if weak else
                    "Review sensitive configuration. Avoid committing "
                    "credentials to version control; use a secret manager."
                ),
                file=str(path),
            ))

        rule = RULES.get(key)
        if rule and lowered in rule.unsafe_values:
            findings.append(Finding(
                line=number, key=key, rule_id=rule.rule_id,
                severity=rule.severity, title=rule.title,
                recommendation=rule.recommendation, file=str(path),
            ))

    return findings


def scan_config(path):
    """Backward-compatible API: list of (line, key, recommendation)."""
    return [f.as_tuple() for f in scan_config_detailed(path)]


def _normalize(findings):
    normalized = []
    for item in findings:
        if isinstance(item, Finding):
            entry = asdict(item)
            entry["rule"] = entry["key"]  # backward-compatible alias
            normalized.append(entry)
        else:
            line, key, recommendation = item
            normalized.append({
                "line": line, "key": key, "rule": key, "rule_id": "OS000",
                "severity": "medium", "title": key,
                "recommendation": recommendation, "file": "",
            })
    return normalized


def summarize(findings) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    for item in _normalize(findings):
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    return counts


def generate_report(findings) -> dict:
    normalized = _normalize(findings)
    return {
        "tool": "OpenShield",
        "version": VERSION,
        "total_findings": len(normalized),
        "summary": summarize(findings),
        "findings": normalized,
    }


def generate_sarif(findings) -> dict:
    """SARIF 2.1.0 report, ingestible by GitHub code scanning."""
    normalized = _normalize(findings)
    level = {"critical": "error", "high": "error",
             "medium": "warning", "low": "note"}
    rules, results = {}, []
    for item in normalized:
        rules.setdefault(item["rule_id"], {
            "id": item["rule_id"],
            "name": item["key"],
            "shortDescription": {"text": item["title"]},
            "fullDescription": {"text": item["recommendation"]},
            "defaultConfiguration": {"level": level[item["severity"]]},
        })
        results.append({
            "ruleId": item["rule_id"],
            "level": level[item["severity"]],
            "message": {"text": f"{item['title']}: {item['recommendation']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["file"] or "config"},
                    "region": {"startLine": item["line"]},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "OpenShield",
                "version": VERSION,
                "informationUri": "https://github.com/novaesjoao-cloud/openshield-security",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


_COLORS = {"critical": "\033[1;31m", "high": "\033[31m",
           "medium": "\033[33m", "low": "\033[36m"}
_RESET = "\033[0m"


def format_text(findings, color=False) -> str:
    normalized = _normalize(findings)
    lines = [f"OpenShield v{VERSION}", "-" * 56]
    for item in normalized:
        tag = f"[{item['severity'].upper()}]"
        if color:
            tag = f"{_COLORS[item['severity']]}{tag}{_RESET}"
        location = f"{item['file']}:" if item["file"] else ""
        lines.append(f"{tag} {location}{item['line']}: {item['key']} "
                     f"({item['rule_id']}) — {item['title']}")
        lines.append(f"  Recommendation: {item['recommendation']}")
    lines.append("-" * 56)
    if normalized:
        summary = summarize(findings)
        detail = ", ".join(f"{summary[s]} {s}" for s in reversed(SEVERITIES)
                           if summary[s])
        lines.append(f"Findings: {len(normalized)} ({detail})")
    else:
        lines.append("No known issues detected. ✅")
    return "\n".join(lines)


def _collect_files(paths):
    files = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if candidate.is_file() and (
                    candidate.name.startswith(".env")
                    or candidate.suffix in {".env", ".ini", ".cfg", ".conf"}
                ):
                    files.append(candidate)
        else:
            files.append(path)
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="openshield",
        description="OpenShield Security Toolkit — offline configuration scanner",
    )
    parser.add_argument("files", nargs="+",
                        help="Configuration file(s) or directory to inspect")
    parser.add_argument("--format", choices=("text", "json", "sarif"),
                        default="text", help="Output format (default: text)")
    parser.add_argument("--json", action="store_true",
                        help="Alias for --format json")
    parser.add_argument("--output", "-o", help="Write report to this file")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="low",
                        help="Lowest severity that fails the run (default: low)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)

    findings = []
    for path in _collect_files(args.files):
        try:
            findings.extend(scan_config_detailed(path))
        except (OSError, UnicodeError):
            print(f"Error: Unable to read file: {path}", file=sys.stderr)
            return 2

    fmt = "json" if args.json else args.format
    if fmt == "json":
        output = json.dumps(generate_report(findings), indent=2)
    elif fmt == "sarif":
        output = json.dumps(generate_sarif(findings), indent=2)
    else:
        use_color = (not args.no_color and "NO_COLOR" not in os.environ
                     and sys.stdout.isatty())
        output = format_text(findings, color=use_color)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    threshold = _SEVERITY_RANK[args.fail_on]
    failed = any(_SEVERITY_RANK[f.severity] >= threshold for f in findings)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())


#!/usr/bin/env python3

import argparse
import json
import sys
from pathlib import Path

VERSION = "0.4.0"

RULES = {
    "DEBUG": (
        {"true", "1", "yes"},
        "Disable debug mode in production."
    ),
    "APP_ENV": (
        {"development", "dev"},
        "Use a production environment."
    ),
    "SESSION_COOKIE_SECURE": (
        {"false", "0", "no"},
        "Enable secure session cookies."
    ),
    "SESSION_COOKIE_HTTPONLY": (
        {"false", "0", "no"},
        "Enable HttpOnly session cookies."
    ),
    "ALLOWED_HOSTS": (
        {"*"},
        "Restrict allowed hosts."
    ),
    "SSL_VERIFY": (
        {"false", "0", "no"},
        "Enable SSL certificate verification."
    ),
}

SENSITIVE_FIELDS = {
    "API_KEY",
    "SECRET_KEY",
    "ACCESS_TOKEN",
    "DATABASE_PASSWORD",
    "PRIVATE_KEY",
    "CLIENT_SECRET",
    "PASSWORD",
    "AUTH_TOKEN",
}


def scan_config(path):
    findings = []

    content = path.read_text(encoding="utf-8")

    for number, line in enumerate(
        content.splitlines(), start=1
    ):
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip().upper()
        value = value.strip().strip("\"'")

        if key in SENSITIVE_FIELDS and value:
            findings.append((
                number,
                key,
                "Review sensitive configuration. "
                "Avoid committing credentials to "
                "version control."
            ))

        if key in RULES:
            unsafe, recommendation = RULES[key]

            if value.lower() in unsafe:
                findings.append((
                    number,
                    key,
                    recommendation
                ))

    return findings


def generate_report(findings):
    return {
        "tool": "OpenShield",
        "version": VERSION,
        "total_findings": len(findings),
        "findings": [
            {
                "line": number,
                "rule": key,
                "recommendation": recommendation
            }
            for number, key, recommendation in findings
        ]
    }


def main():
    parser = argparse.ArgumentParser(
        description="OpenShield Security Toolkit"
    )

    parser.add_argument(
        "file",
        help="Local configuration file to inspect"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=VERSION
    )

    args = parser.parse_args()

    try:
        findings = scan_config(Path(args.file))
    except (OSError, UnicodeError):
        print(
            "Error: Unable to read file.",
            file=sys.stderr
        )
        return 2

    if args.json:
        print(json.dumps(
            generate_report(findings),
            indent=2
        ))
    else:
        print(f"OpenShield v{VERSION}")
        print("-" * 40)

        for number, key, recommendation in findings:
            print(f"[WARNING] Line {number}: {key}")
            print(f"Recommendation: {recommendation}")

        print("-" * 40)
        print(f"Findings: {len(findings)}")

        if not findings:
            print("No known issues detected.")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

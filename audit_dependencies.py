
#!/usr/bin/env python3

import argparse
import subprocess
import sys
from pathlib import Path
from importlib.util import find_spec


def main():
    parser = argparse.ArgumentParser(
        description="OpenShield Dependency Audit"
    )

    parser.add_argument(
        "file",
        help="Local pinned requirements file"
    )

    args = parser.parse_args()
    path = Path(args.file).resolve()

    if not path.is_file():
        print("Error: Requirements file not found.")
        return 2

    if find_spec("pip_audit") is None:
        print("Optional dependency not installed.")
        print("Install with: python -m pip install pip-audit")
        return 2

    command = [
        sys.executable,
        "-m",
        "pip_audit",
        "--no-deps",
        "--disable-pip",
        "-r",
        str(path)
    ]

    try:
        result = subprocess.run(
            command,
            check=False
        )
        return result.returncode

    except OSError:
        print("Error: Unable to execute dependency audit.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

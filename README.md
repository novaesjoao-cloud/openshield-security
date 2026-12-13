
# OpenShield Security

![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Version](https://img.shields.io/badge/version-0.1.0-orange)

## Overview

OpenShield is an open-source defensive security
toolkit designed to help developers identify
insecure configurations in their own projects.

## Features

- Debug mode detection
- Insecure session cookie detection
- SSL verification checks
- Wildcard host detection
- Environment configuration analysis
- Security recommendations
- Local analysis without data collection

## Installation

```bash
git clone https://github.com/novaesjoao-cloud/openshield-security.git
cd openshield-security
```

## Usage

```bash
python openshield.py example.env
```

## Running tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- [x] Configuration security scanner
- [x] Automated testing workflow
- [ ] Local exposed secret detection
- [ ] Dependency security analysis
- [ ] JSON security reports
- [ ] Expanded configuration support
- [ ] Multilingual documentation

## Disclaimer

OpenShield is intended for defensive security.
Use it only on files you own or are authorized
to inspect.

The tool does not guarantee complete security.

## Author

Joao Novaes

## License

MIT License

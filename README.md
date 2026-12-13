
<p align="center">
  <img src="./logo.png" alt="OpenShield Security" width="280">
</p>

# 🛡️ OpenShield Security

![Version](https://img.shields.io/badge/version-0.4.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![CI](https://github.com/novaesjoao-cloud/openshield-security/actions/workflows/tests.yml/badge.svg)

## About

OpenShield is an open-source defensive security
toolkit designed to help developers improve
the security of their own projects.

## Features

- Security configuration analysis
- 6 configuration security rules
- 8 sensitive configuration field checks
- JSON security reports
- Optional dependency auditing with pip-audit
- 21 automated unit tests
- Privacy-focused local configuration analysis
- MIT open-source license

## Installation

    git clone https://github.com/novaesjoao-cloud/openshield-security.git
    cd openshield-security

## Usage

Run the demonstration:

    python openshield.py examples/demo.env

Generate a JSON report:

    python openshield.py examples/demo.env --json

## Dependency Auditing

    python -m pip install pip-audit
    python audit_dependencies.py requirements.txt

Use a trusted requirements file with pinned
versions. Dependency auditing requires internet
access.

## Testing

    python -m unittest discover -s tests -v

## Privacy and Limitations

Configuration analysis runs locally.
Sensitive values are omitted from findings.

OpenShield may produce false positives and
does not guarantee complete security.

## Sobre o projeto 🇧🇷

OpenShield é uma ferramenta gratuita de
segurança defensiva e código aberto, criada
para auxiliar desenvolvedores na identificação
de configurações inseguras, campos sensíveis
e dependências vulneráveis.

## Contributing

Contributions, suggestions and improvements
are welcome.

See CONTRIBUTING.md and SECURITY.md.

## Roadmap

- Expanded configuration format support
- Improved detection rules
- HTML security reports
- Better command-line experience
- Community-driven improvements

## Maintainer

Joao Novaes
GitHub: @novaesjoao-cloud

## License

MIT License

<p align="center">
  <img src="assets/banner.svg" alt="OpenShield Security" width="100%">
</p>

<p align="center">
  <strong>Pegue a configuração insegura antes que a produção pegue você.</strong><br>
  O OpenShield analisa seus arquivos de configuração em busca de
  ajustes perigosos, segredos expostos e dependências vulneráveis —
  100% localmente, com níveis de severidade, exit codes prontos pra CI
  e relatórios SARIF pro code scanning do GitHub.
</p>

<p align="center"><a href="README.md">Read in English</a></p>

---

## Começando

```bash
git clone https://github.com/novaesjoao-cloud/openshield-security.git
cd openshield-security

# Demo (valores fictícios, achados reais)
python openshield.py examples/demo.env

# Seu projeto: arquivo, vários arquivos ou diretório inteiro
python openshield.py .env.production
python openshield.py ./config --format json --output relatorio.json
```

## Destaques

- 🔒 **Privacidade** — roda 100% offline; valores de segredos **nunca**
  são impressos, salvos ou transmitidos
- 🎯 **Severidades** — `critical` / `high` / `medium` / `low`, com IDs
  de regra estáveis (`OS001`…)
- 🚦 **Gate de CI** — `--fail-on high` quebra o build só no que importa
- 📊 **Relatórios** — texto colorido, JSON e **SARIF**
- 📦 **Zero dependências** — só biblioteca padrão do Python 3.11+
- 🧪 **32 testes automatizados**, CI em Python 3.11 / 3.12 / 3.13

## O que ele verifica

14 regras de configuração + 12 campos sensíveis: `DEBUG` ligado,
cookies sem `Secure`/`HttpOnly`, `ALLOWED_HOSTS=*`, CORS liberado pra
todo mundo, verificação TLS desligada, segredos fracos/padrão
(`admin`, `changeme`…) e mais. Catálogo completo em
[docs/RULES.md](docs/RULES.md). Placeholders (`<sua-chave>`,
`${API_KEY}`) são ignorados — `.env.example` não gera falso positivo.

## Auditoria de dependências

```bash
python -m pip install pip-audit
python audit_dependencies.py requirements.txt
```

## Testes

```bash
python -m unittest discover -s tests -v
```

## Licença

[MIT](LICENSE) © João Novaes

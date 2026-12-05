# WebGuild

Security and health checks for websites. This is the scanner engine (Phase 1 of the
[product plan](doc/WebGuild%20Product%20Plan.md)); the cloud dashboard and the agent build on it.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```powershell
webguild scan https://example.com                 # basic checks on any public site
webguild scan https://mysite.com --deep           # + exposed files and Supabase (your sites only)
webguild scan https://mysite.com --explain        # also say why each finding matters
webguild scan https://mysite.com -v               # show every check, passed and skipped

webguild init                                     # write webguild.yaml, then list your sites
webguild scan                                     # scan every site in webguild.yaml
webguild scan --site shop --json report.json      # one site, full JSON report
webguild scan --fail-on high                      # exit code 1 on high/critical (for CI)
webguild checks                                   # list all checks
```

Exit codes: `0` OK, `1` findings at or above `--fail-on`, `2` usage or config error.

## Checks

| ID | Checks | Deep |
|---|---|---|
| UP-1, UP-2 | Site responds, no errors, not slow | |
| TLS-1, TLS-2 | HTTPS used; HTTP redirects to HTTPS; no downgrade to HTTP | |
| TLS-3, TLS-4, TLS-5 | Certificate valid, not expiring, TLS 1.3 | |
| PQ-1 | Post-quantum key exchange (needs Python 3.15+ / OpenSSL 3.5+ to fully check) | |
| HDR-1..6, CSP-1, CSP-2 | HSTS, CSP strictness and nonce reuse, nosniff, clickjacking, privacy headers, version leaks | |
| CK-1 | Cookie Secure / HttpOnly / SameSite | |
| SEC-1 | security.txt (RFC 9116) | |
| DNS-1, DNS-2 | SPF and DMARC (skipped on platform domains like github.io, vercel.app) | |
| EXP-1 | `.env`, `.git`, backups, SQL dumps, phpinfo, … publicly readable | yes |
| SUPA-1, SUPA-2 | Supabase tables readable with the public key; service_role key leaked | yes |

**Deep checks** request non-public paths or test database access. They only run on sites
marked `deep: true` in the config, or with `--deep` after confirming ownership. They are
read-only and never store file contents, keys or row values: only paths, sizes, and table
and column names.

## Layout

```text
src/webguild/
├── core/       # shared by scanner, agent and cloud: models, config, plain-language catalog
├── scanner/    # network access, per-site context, engine, checks/
└── cli/        # `webguild` command (Typer + Rich)
tests/          # pytest; fake network, no internet needed
```

**Adding a check:** add the plain-language text to `core/catalog.py`, write an async function
decorated with `@check(...)` in `scanner/checks/`, and add tests with a fake site in
`tests/test_scan.py`.

## Development

```powershell
pytest -q
ruff check src tests
```

## Libraries

httpx (HTTP/2, async), pydantic (models and config), Typer + Rich (CLI), dnspython (DNS),
cryptography (certificates), tldextract (domain parsing), certifi (CA bundle), PyYAML.

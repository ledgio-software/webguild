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

## Cloud (Phase 2)

Accounts, sites, scheduled scans, uptime checks, email alerts and the dashboard.

```powershell
pip install -e ".[cloud,dev]"
webguild-cloud web                  # dashboard on http://127.0.0.1:8000
webguild-cloud worker               # in a second terminal: scans, uptime, alerts
webguild-cloud set-plan you@example.com pro   # change a plan (until billing exists)
webguild-cloud send-test-email you@example.com  # check the SMTP settings
webguild-cloud make-admin you@example.com   # staff access to /admin (--remove to undo)
webguild-cloud migrate              # bring the database up to date (once per deploy)
webguild-cloud make-migration "add x"   # after changing cloud/models.py; review the file
```

The public scan page is at `/scan` (where visitors land when not logged in).

**Email** goes through any SMTP server. To start, a Gmail or Google Workspace account with an
[app password](https://myaccount.google.com/apppasswords) is enough (about 500 emails a day);
move to a sending service (Amazon SES, Postmark, Brevo) when there are more users: only the
settings change. Example `.env`:

```ini
WEBGUILD_SMTP_HOST=smtp.gmail.com
WEBGUILD_SMTP_PORT=587
WEBGUILD_SMTP_USERNAME=you@gmail.com
WEBGUILD_SMTP_PASSWORD=your-16-letter-app-password
WEBGUILD_SMTP_FROM=WebGuild <you@gmail.com>
```

Settings come from `WEBGUILD_*` environment variables or a `.env` file:

| Variable | Default | Notes |
|---|---|---|
| `WEBGUILD_DATABASE_URL` | `sqlite+aiosqlite:///./webguild-dev.db` | Production: `postgresql+asyncpg://user:pass@host/db` |
| `WEBGUILD_BASE_URL` | `http://localhost:8000` | Used in alert email links |
| `WEBGUILD_SECURE_COOKIES` | `false` | **Set `true` in production** (HTTPS) |
| `WEBGUILD_SECRET_KEY` | none | **Required in production**: encrypts two-factor secrets. A long random value; if lost, everyone sets up two-factor login again |
| `WEBGUILD_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM` | none | Without a host, emails are printed to the log. Port 587 uses STARTTLS, 465 uses TLS |
| `WEBGUILD_WORKER_POLL_SECONDS` | `15` | How often the worker looks for due work |
| `WEBGUILD_AUTO_MIGRATE` | `true` | Migrate on start. **Set `false` in production** and run `migrate` per deploy |
| `WEBGUILD_PUBLIC_SCANS_PER_HOUR` | `10` | Public scans per visitor IP |
| `WEBGUILD_ALLOW_PRIVATE_ADDRESSES` | `false` | Development only: let the cloud check `localhost` and private networks |

How it works:

- **Data separation.** Every customer row has an `org_id`; all queries go through
  `cloud/tenancy.py`. Another organisation's data always answers "not found".
- **Queue in the database.** Each site has `next_scan_at` and `next_uptime_at`. Workers claim
  due sites with a conditional `UPDATE`, so several workers never run the same job.
- **No false "down" alerts.** A failed check is retried before alerting, and canary URLs
  confirm our own connection works. If they fail too, nothing is marked down.
- **Deep checks** run only on paid plans, for sites whose owner is verified (DNS TXT record
  at `_webguild-verify.<host>` or a file at `/.well-known/webguild-verification.txt`).
- **Our own security.** Argon2id passwords, server-side sessions, CSRF tokens on every form,
  login rate limiting, strict CSP with per-request nonces, no third-party scripts. A test runs
  WebGuild's scanner against the dashboard.
- **Email links.** New users confirm their email before adding sites, and alerts only go to
  confirmed addresses. "Forgot password" sends a one-hour, single-use link; resetting logs out
  every other device. The answer is the same whether or not an account exists. Only token
  hashes are stored.
- **Public addresses only (SSRF protection).** The cloud fetches addresses strangers type in,
  so `scanner/guard.py` checks every connection, redirects included: the name is resolved
  once, every address must be on the public internet, only web ports (80, 443, 8080, 8443)
  are allowed, and we connect to exactly the address we checked. In production, also block
  `169.254.169.254` and private ranges in the server's outbound firewall as a second layer.
- **Public scan page.** Basic checks only, never deep; an A+ to F grade (`core/grade.py`);
  10 scans per hour per visitor; the same address within 10 minutes reuses the result;
  reports have unguessable links, are not indexed by search engines, and are deleted after
  30 days. Visitors' IP addresses are not stored.
- **Migrations** (Alembic, in `cloud/migrations/`). A test checks that the migrations build
  exactly the schema in `models.py`, and that downgrading works.

- **Admin back office** (`/admin`, staff only; others get "not found"). Overview numbers,
  customer search by name, email or website, plan changes, confirming an email by hand,
  logging a user out everywhere, and a problems page (sites down, failed scans, email
  errors). Every view of a customer's account and every change goes to the audit log.

- **Two-factor login** with any authenticator app (`cloud/twofactor.py`). Required for staff
  before `/admin` opens; optional for customers on the Account page. Secrets are encrypted
  with `WEBGUILD_SECRET_KEY`, codes can't be reused, ten single-use recovery codes are shown
  once, and a password reset still asks for the code. Staff can reset it for a customer who
  lost their phone (audited).

- **Team members.** The owner invites people by email (a 7-day, single-use link); team size
  comes from the plan (1 / 3 / 10). Members see all sites and get alerts; only the owner
  changes the team or deletes the account. Members can leave.
- **Data rights** (`cloud/datarights.py`). Anyone in the team can download all the account's
  data as JSON (never passwords or keys). The owner can delete the account, confirmed with
  the account name, password and two-factor code: everything goes, everyone gets a goodbye
  email, and the staff audit log keeps the actions but not the customer's details.

- **Accept a risk / mark as fixed** (`cloud/decisions.py`). Accepted problems stop counting
  toward the site's status and alerts, with a note for the team, and can be undone. "I fixed
  it" hides the problem and rescans at once to confirm.
- **Weekly summary email** (`cloud/summary.py`): each site's outages and open problems.
  Team members can turn it off on the Account page.
- **Help pages** (`/help`, content in `core/help.py`): a step-by-step guide for every check,
  for Vercel, Netlify, Cloudflare, Nginx, Apache/cPanel and WordPress. A test makes sure
  every check has one.
- **Legal pages**: `/terms`, `/privacy` and `/scanner` (what our scanner does and how to opt
  out). They are drafts until reviewed by a lawyer; set `WEBGUILD_LEGAL_DRAFT=false` then.
  Also set `WEBGUILD_COMPANY_NAME` and `WEBGUILD_SUPPORT_EMAIL`.

Not yet: billing (Paystack), WhatsApp and webhook alerts, PDF reports.

## Layout

```text
src/webguild/
├── core/       # shared by scanner, agent and cloud: models, config, plain-language catalog
├── scanner/    # network access, per-site context, engine, checks/
├── cli/        # `webguild` command (Typer + Rich)
└── cloud/      # FastAPI app, models, worker, alerts, plans, web/ (templates, static)
tests/          # pytest; fake network, no internet needed (tests/cloud for the cloud)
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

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

**Pulse** (heartbeats for backups and cron jobs; the URL comes from the dashboard):

```powershell
webguild pulse run https://.../v1/ping/TOKEN -- ./backup.sh   # report start, success or failure
webguild pulse ping https://.../v1/ping/TOKEN [--fail -m "note"]
```

**Agent** (servers and computers; `pip install "webguild[agent]"`, the code comes from
Systems → Add system in the dashboard):

```powershell
webguild-agent enroll ABCD-2345 --server https://your-webguild   # connect this machine
webguild-agent install-service                                   # run at start-up (admin/root)
webguild-agent once                                              # print exactly what we send
webguild-agent status | run | tray | uninstall
```

For web apps (FastAPI, Flask, Django), `webguild.pulse` has middleware that checks in every
5 minutes with request and error counts, and reports a failure when most requests fail:
`app.add_middleware(PulseASGI, url=...)`, `PulseWSGI(app.wsgi_app, url)`, or
`webguild.pulse.DjangoPulseMiddleware` with `WEBGUILD_PULSE_URL` in settings.

In Python: `from webguild.pulse import monitor` and `with monitor(url): run_backup()`.
Reporting never breaks the job: network errors are retried, then logged and ignored.

Exit codes: `0` OK, `1` findings at or above `--fail-on`, `2` usage or config error.

## Checks

| ID | Checks | Deep |
|---|---|---|
| UP-1, UP-2 | Site responds, no errors, not slow | |
| TLS-1, TLS-2 | HTTPS used; HTTP redirects to HTTPS; no downgrade to HTTP | |
| TLS-3, TLS-4, TLS-5 | Certificate valid, not expiring, TLS 1.3 | |
| PQ-1 | Post-quantum key exchange: we send our own TLS 1.3 hello offering X25519MLKEM768 and read only the server's answer (`scanner/pqtls.py`), so it works on any Python | |
| INT-1 | Domain expires within 30 days (RDAP via rdap.org; skipped where the registry has no RDAP, e.g. .gh) | |
| INT-2 | Domain has no transfer lock (RDAP status) | |
| INT-3 | Site is on Google's malware or phishing lists (needs `WEBGUILD_WEB_RISK_KEY`) | |
| INT-4 | Nameservers (NS) or mail servers (MX) changed since the first scan or the last accepted change: a possible domain hijack | |
| INT-5 | Look-alike domains registered (about 200 dnstwist-style names: other endings, look-alike characters, missing, doubled, swapped or neighbouring letters, hyphens, words such as login or secure); medium when they take email. Public DNS only; reported until "We know these" | |
| INT-6 | Subdomain takeover: subdomains from public certificate logs whose CNAME points at a name that no longer exists (critical when its domain is unregistered, high on services such as GitHub Pages, Heroku, Azure, S3). Verified sites also get one page load per pointed subdomain to spot a service's "no such site" page | |
| NET-1 | Remote access open to the internet: RDP, VNC, Telnet, SMB/NetBIOS | deep |
| NET-2 | A database or cache open to the internet: MySQL, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, Elasticsearch, CouchDB, Memcached | deep |
| NET-3 | A server control API open: Docker without TLS (2375), etcd, kubelet, Kubernetes API | deep |
| NET-4 | FTP open (passwords and files sent unencrypted) | deep |
| NET-5 | SSH open (info: fine with key-only logins) | deep |
| HDR-1..6, CSP-1, CSP-2 | HSTS, CSP strictness and nonce reuse, nosniff, clickjacking, privacy headers, version leaks | |
| CK-1 | Cookie Secure / HttpOnly / SameSite | |
| SEC-1 | security.txt (RFC 9116) | |
| DNS-1, DNS-2 | SPF and DMARC (skipped on platform domains like github.io, vercel.app) | |
| EXP-1 | `.env`, `.git`, backups, SQL dumps, phpinfo, … publicly readable | yes |
| SUPA-1, SUPA-2 | Supabase tables readable with the public key; service_role key leaked | yes |

**Developer API**: everything in the dashboard as JSON, for the customer's own code (CI
pipelines, internal dashboards, scripts). Owners make keys on the Developers page; a key is
read-only or read-and-write, shown once, stored as a SHA-256 hash and can be revoked. Keys
start with `wg_` so secret scanners can spot a leaked one. Limits per key per minute: Free 30,
Pro 120, Agency 600. Reference: `/developers/docs`; OpenAPI: `/v1/openapi.json`.

```sh
curl -H "Authorization: Bearer wg_..." https://app.example.com/v1/sites
curl -X POST -H "Authorization: Bearer wg_..." https://app.example.com/v1/sites/<id>/scan
```

**Known exploited holes**: CISA's Known Exploited Vulnerabilities catalog
(`WEBGUILD_KEV_FEED`, fetched daily, cached with the OSV records) marks packages whose holes
attackers are using now. They are listed first, as critical whatever their score, with
ransomware use noted, also when no update exists yet. Applies to systems and to the
release gate. The open-services check (NET-1 to NET-5) is a TCP connect and close to about
20 ports on the addresses a verified site points to; nothing is sent.

**Protect APIs** (`/v1/protect/...`), called by the customer's app while it runs. A
"protect only" key can call these and nothing else, so a key on an app server can't read
the account if it leaks.
- `login`: report each login (`attempt` before the password check, then `failure` or
  `success`) and get `allow`, `challenge` or `block`. Rules: 5/10 failures on one account in
  15 minutes (challenge/block), 20/50 from one address, 5 accounts failed from one address
  in an hour (block: password spraying), 100 failures across the app in 5 minutes
  (challenge everyone, and an "attack" alert). User names and addresses are stored only as
  HMAC hashes keyed per organization, for 24 hours; IPv6 counts per /64.
- `password`: k-anonymity range lookup on Have I Been Pwned (first 5 hex characters of the
  SHA-1; padded answers). `WEBGUILD_PWNED_PASSWORDS_API` (empty switches it off).
- `url`: Google Web Risk lookup (needs `WEBGUILD_WEB_RISK_KEY`), cached up to 30 minutes.
Limits per key per minute: Free 120, Pro 1,200, Agency 6,000.

**Release gate**: `POST /v1/dependencies/check` takes an app's lock files (requirements.txt,
Pipfile.lock, poetry.lock, uv.lock, package-lock.json, yarn.lock, Cargo.lock, composer.lock,
Gemfile.lock, go.mod), looks every pinned package up on OSV.dev and answers which have known
holes, the version that fixes them, and whether the build should stop (`fail_on`). A file it
can't read never passes. Nothing sent is stored. `webguild_check.py` (served at
`/static/webguild_check.py`, standard library only) runs it in any CI, optionally scans a
site and waits, and writes the GitHub job summary; `integrations/github-action` wraps it.
Exit codes: 0 passed, 1 failed, 2 could not check.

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
| `WEBGUILD_PAYSTACK_SECRET_KEY` | — | Paystack secret key; set the webhook URL in Paystack to `<base_url>/billing/paystack` |
| `WEBGUILD_PAYSTACK_PLAN_PRO`, `..._AGENCY` | — | Paystack plan codes for monthly card payments |
| `WEBGUILD_PRICE_PRO_GHS`, `..._AGENCY_GHS` | `150`, `750` | Monthly prices in cedis (prepaid uses them too) |
| `WEBGUILD_BILLING_GRACE_DAYS` | `7` | Days after a failed renewal or expired time before moving to Free |
| `WEBGUILD_WHATSAPP_TOKEN`, `..._PHONE_NUMBER_ID` | — | Meta WhatsApp Cloud API; without them messages go to the log |
| `WEBGUILD_WHATSAPP_ALERT_TEMPLATE`, `..._CODE_TEMPLATE` | `webguild_alert`, `webguild_code` | Approved message templates |
| `WEBGUILD_WHATSAPP_DAILY_LIMIT` | `50` | WhatsApp messages per account per day |
| `WEBGUILD_AGENT_DOWNLOADS` | — | Folder with the built agent installers (see `packaging/`); enables the download links and `/install-agent.sh` |
| `WEBGUILD_OSV_API` | `https://api.osv.dev` | Where systems' installed packages are checked for known security holes; empty turns the check off |
| `WEBGUILD_WEB_RISK_KEY` | — | Google Web Risk API key: checks each site against Google's malware and phishing lists (check INT-3); skipped without it |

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
  with AES-256-GCM (key derived from `WEBGUILD_SECRET_KEY`; older Fernet values are still
  read and re-encrypted by `webguild-cloud migrate`), codes can't be reused, ten single-use recovery codes are shown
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

- **Pulse heartbeats** (`cloud/pulse.py`, `/heartbeats`). Each scheduled job gets a secret
  URL: `/v1/ping/TOKEN` on success, `/fail` (a POST body becomes the message), `/start` to
  time runs. GET, POST and HEAD all work; answers are plain text; 60 check-ins a minute per
  job. The web app only records check-ins; the worker decides the state (new, up, late,
  failed) and alerts on changes. **Our outage is not their outage:** the web app records that
  it is up every 30 seconds, and a job is only called late if we were up when its check-in
  was due (otherwise it gets a full grace period after we come back). 3 / 20 / 100 per plan.
  Only the newest 50 check-ins are kept; no IP addresses.

- **Systems: the WebGuild Agent** (`agent/` on the machine, `cloud/agents.py` in the
  cloud, `/systems`). "Add system" gives a one-time code (1 hour, single use, stored
  hashed); the agent swaps it for its own token (stored hashed; removing the system revokes
  it). Every 60 seconds it sends CPU, memory, disks, the boot time, the services the
  customer chose to watch, one local address (checked from the machine itself) and, on
  Windows, Microsoft Defender and pending updates. Every 6 hours it also reads the local SSH
  server's greeting and algorithm list (never logs in) to see whether SSH offers
  post-quantum key exchange. **Network guard** (`agent/netguard.py`) looks for the traces
  attack tools leave: TCP ports open to the network with the program that owns them (the
  cloud learns the usual ones from the first report; a new one is a medium problem until
  the customer clicks "It's expected", and backdoor ports such as 4444 or 31337 are
  critical and never learnt), the router's hardware address changing or being claimed by
  other machines (ARP spoofing, as done by ArpSpoof and Ettercap), and Linux network cards in
  promiscuous mode (packet sniffing). Inside the network it also counts devices on the
  local network first seen in the last 24 hours (hardware addresses are kept on the machine
  as salted hashes; a network seen for the first time is learnt for an hour), and the
  connections programs open to botnet control servers (abuse.ch Feodo Tracker, fetched by
  the cloud every 6 hours and served at `GET /v1/agent/blocklist`; matched on the machine)
  or to ports that backdoors, mining pools, IRC botnets and Tor use. It sends ports, program
  names, yes/no and counts, never traffic, addresses or hardware addresses. **Software updates** (`agent/inventory.py`,
  `cloud/vulns.py`): on Linux the agent sends the installed source packages and versions
  (dpkg, rpm or apk) at most once a day and only when they change; the worker matches them
  against [OSV.dev](https://osv.dev) (the distributions' own advisories; free, no key, only
  package names and versions leave our server) daily and on each new list. Only holes an
  update already fixes count: high and critical ones one package at a time, the rest as one
  line; the page lists each package, the version to update to and the advisories. Debian
  advisories without a rating use the upstream CVE's CVSS 3 score; records are cached for
  everyone for 7 days. **Security events** (`agent/events.py`), worked out on the machine:
  failed logins over the last 15 minutes (new lines of /var/log/auth.log or /var/log/secure;
  Windows event 4625), 30 or more is a high problem; administrator accounts (sudo/wheel/admin
  groups and uid 0; the local Administrators group by SID on Windows), learnt from the first
  report like ports, a new one is high until "It's expected"; and, when the customer names a
  website folder, files added, changed or removed since a snapshot kept in the agent's folder
  (size and modified time; .git and caches skipped), a new server-side script (.php, .jsp,
  .aspx, ...) being critical as that is how webshells arrive. "Accept the changes" raises
  `files_baseline` in the settings and the agent takes a new snapshot. Only counts, account
  names and paths inside the chosen folder are sent, never log lines, IP addresses or file
  contents. `install-service` gives the agent read access to the logs (the adm group on
  Debian/Ubuntu, Event Log Readers on Windows). **Logins and protections**
  (`agent/hardening.py`, every 6 hours, reading settings only): on Linux, whether SSH accepts
  passwords (sshd_config and its includes, first value wins, Match blocks ignored, PAM
  keyboard-interactive counted), allows root or empty passwords, whether a firewall runs
  (ufw, firewalld, nftables) and automatic security updates are on; on Windows, from the
  registry, firewall profiles turned off (group policy first), the SMBv1 server, and Remote
  Desktop without Network Level Authentication. Only yes/no answers are sent; unknown is
  never a problem. The worker alerts when a system stops
  reporting (with the same our-outage rule as Pulse), a disk passes the chosen level, a
  watched service stops, the local address fails, Defender is off, updates are waiting, SSH
  isn't quantum-ready (low), or the machine restarted; problems that clear are reported as fixed, in the same email.
  1 / 5 / 25 systems per plan.
  **Fixed safety rules:** outbound HTTPS only (no open ports); the cloud sends settings as
  data and can never make the agent run a command; reports hold numbers, names and yes/no
  answers, never file contents, pages or logs; `webguild-agent once` shows exactly what is
  sent. On Linux it runs as its own `webguild-agent` user under systemd hardening. On
  Windows it is a start-up task running as the limited LOCAL SERVICE account, with no time
  limit and automatic restarts; the token folder is readable only by that account and
  administrators. Removed from the dashboard, it exits with code 3 and is not restarted.
  A secret-free `status.json` feeds `webguild-agent status` and the tray icon (green /
  amber / red, "Open dashboard").
- **Agent installers** (`packaging/`, built by `.github/workflows/agent.yml`):
  `build_agent.py` makes stand-alone programs with PyInstaller (no Python needed on the
  machine); `windows/webguild-agent.iss` is the Inno Setup installer, which asks for the
  code (or `/VERYSILENT /CODE=... /SERVER=...` for many machines) and adds the tray icon;
  `linux/nfpm.yaml` makes .deb and .rpm packages. Put the built files in the folder named
  by `WEBGUILD_AGENT_DOWNLOADS`: the dashboard then offers the Windows installer, and Linux
  installs with `curl -fsSL https://<server>/install-agent.sh | sudo sh -s -- CODE` (the
  script checks the SHA-256 of what it downloads).
  Before the public release: a code-signing certificate for Windows (SmartScreen), and
  testing the Windows service and Linux packages on real machines. Later: macOS, automatic
  signed updates.

- **Alert channels** (`cloud/channels.py`, `/channels`): WhatsApp (Pro and Agency), and
  Slack, Discord, Teams and signed JSON webhooks (Agency), each with its own minimum
  severity. `raise_alert` queues a message per channel; the worker sends it with retries
  (1, 5, 15, 60 minutes) and shows the result under Recent messages. Webhook addresses are
  stored encrypted, must belong to the service named (Slack URLs on hooks.slack.com, ...),
  and are called through the public-addresses-only network. JSON webhooks are signed
  (`X-WebGuild-Signature: sha256=HMAC(secret, timestamp + "." + body)`). A WhatsApp number
  gets alerts only after the owner types the 6-digit code we send it; messages use Meta's
  WhatsApp Cloud API with approved templates, capped per account per day. Without a Meta
  token they are printed to the log.
- **Billing** (`cloud/billing.py`, `/billing`), with Paystack in cedis. Monthly card
  subscriptions renew automatically; Mobile Money (or card) pays 1, 3 or 12 months ahead
  (12 for the price of 10), with reminders 7 days and 1 day before the end. Paystack's
  webhook (`/billing/paystack`, signed with our secret key) is the authority, and each
  payment counts once. Failed renewals and expired time get a grace period, then the account
  moves to Free. **Nothing is ever deleted on a downgrade:** what is over the new limits
  (newest first) is paused and shown as such, and comes back after upgrading. Plans set by
  staff (`set-plan`, admin pages) are "manual" and never change automatically.
- **PDF reports** (`cloud/reports.py`, Pro and Agency): each site's report (grade, 30-day
  uptime, problems with how to fix them, accepted risks, alerts) and a monthly report of the
  whole account. On the Agency plan they carry the agency's own name, colour and logo.
- **Costs:** see `doc/Costs.md` before setting prices.

Not yet: grouping repeated alerts, invoices with tax details, refunds (done by hand in the
Paystack dashboard for now).

## Running in production

One server with Docker: PostgreSQL, the dashboard, the worker, Caddy for HTTPS (with
post-quantum key exchange) and daily backups.

```sh
cp deploy/.env.example deploy/.env      # fill it in
docker compose -f deploy/docker-compose.yml up -d --build
```

The full runbook covers the server, the first deploy, updates, backups and restores, and
what to do when something is wrong: [doc/Deploy.md](doc/Deploy.md). `/status` is the public
status page for WebGuild itself. Point an outside monitor at `/status.json`, which returns
`"ok": true` when the dashboard, the monitoring engine and alert sending all work.

## Layout

```text
src/webguild/
├── core/       # shared by scanner, agent and cloud: models, config, plain-language catalog
├── scanner/    # network access, per-site context, engine, checks/
├── cli/        # `webguild` command (Typer + Rich)
├── agent/      # `webguild-agent`: runs on customer machines, reports to the cloud
├── pulse.py    # monitor() helper for scheduled jobs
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

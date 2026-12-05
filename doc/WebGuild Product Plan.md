# WebGuild — Product Plan

Dec 5, 2026 · Draft 1

## Summary

WebGuild is a security and health monitoring service for websites and the servers behind them. Anyone can sign up, add their sites, and get plain-language alerts and reports. There is a free plan with limits, and paid plans for businesses and agencies.

It works like security for a building:

- **Patrol outside.** Our cloud scanners check every site from the internet: is it up, is the SSL certificate valid, are secret files exposed, are the security settings right.
- **A guard inside.** A small program, the **WebGuild Agent**, runs on the customer's server or computer (Windows, Linux or macOS). It reports every minute that the system is alive and well, and watches for files changing and attacks in the logs.
- **Sensors on the doors.** For sites where the agent can't be installed (Vercel, Netlify, shared hosting), a tiny **Pulse** add-on inside the website itself confirms that the site is really working, not just answering.
- **A control room.** The **web dashboard** shows everything in one place and sends alerts by email and WhatsApp.

If the guard or a sensor goes quiet, that is an alert in itself. Silence is never treated as "all fine".

### Scope: websites, apps and systems

*Decided Dec 5, 2026.* WebGuild is not for websites alone. It watches three kinds of things, and new features, data models and wording must work for all three:

| Kind | Examples | How we watch it |
|---|---|---|
| **Websites** | Company sites, shops, WordPress | Cloud uptime checks and security scans |
| **Apps** | Web apps, APIs, mobile app backends, scheduled jobs | API and endpoint checks from the cloud, Pulse heartbeats and middleware inside the app |
| **Systems** | Servers, office computers, VPS, cloud machines | The WebGuild Agent: health, services, Windows Defender and updates, local checks |

Almost everything is written in **Python**, so one person can build and maintain it, and the same check code runs in our cloud and inside the agent.

## Who it is for

| Customer | What they need | Plan |
|---|---|---|
| Me (first customer) | Watch all my own and my clients' sites from one place | Agency (internal) |
| Small businesses with one or two sites | To know when the site is down, hacked or insecure, explained simply | Free → Pro |
| Web agencies and freelancers | To monitor every client site and send branded reports to clients | Agency |
| Companies with their own servers | Inside monitoring of servers, not just websites | Pro / Agency with agents |

The first market is Ghana and West Africa: pricing in cedis, payment by Mobile Money and card through Paystack, and alerts on WhatsApp, which business owners actually read. Large competitors charge in dollars, need a card and target big companies.

## Plans

Prices below are starting guesses to test with the first customers, not decisions.

| | Free | Pro | Agency |
|---|---|---|---|
| Monitored sites (need an account) | 1 | 10 | 50 (more on request) |
| One-off public scan of any URL (basic checks, no account) | Yes | Yes | Yes |
| Agents (servers/computers) | 1 | 5 | 25 |
| Outside scan | Weekly | Daily | Daily |
| Uptime check | Every 15 min | Every 5 min | Every 1 min |
| Checks | Basic (uptime, SSL, headers) | All | All |
| Alerts | Email | Email + WhatsApp | Email + WhatsApp + webhook |
| Reports | On screen | PDF | PDF with the agency's own logo |
| History kept | 7 days | 90 days | 400 days |
| Team members | 1 | 3 | 10 |
| Price (to test) | Free | ~$9/month equivalent in GHS | ~$49/month equivalent in GHS |

Limits are enforced in one place in the code (a `plans.py` table), so changing a plan is one edit.

## The four parts of the product

### 1. Outside scanner (cloud)

Runs on our servers on a schedule and checks each site from the internet. It is the site-scanner module from the existing *WebGuard Project Documentation*, run for many customers instead of one.

| Group | Checks |
|---|---|
| Availability | Site responds, response time, correct status, keyword present on the page |
| SSL / TLS | Certificate valid and not expiring, HTTPS redirect, TLS version, post-quantum key exchange (`X25519MLKEM768`) |
| Security settings | HSTS, CSP (and how strict), clickjacking protection, cookie flags, version leaks, `security.txt` |
| Exposed secrets | `.env`, `.git`, backups, `phpinfo.php` (only on verified domains) |
| Backend misconfiguration | Supabase/Firebase tables readable with the public key (only on verified domains) |
| Old software | WordPress core and plugin versions, JS libraries with known vulnerabilities |
| Domain | Domain expiry, DNS records, email security (SPF, DMARC) |

Every finding comes with **what it means** and **how to fix it**, written for a business owner, plus technical detail for developers.

### 2. WebGuild Agent (installed on customer machines)

A small Python program that runs in the background as a service.

**Installs on:**

| System | How | Runs as |
|---|---|---|
| Windows 10/11, Windows Server | `.exe` installer (PyInstaller + Inno Setup) | Windows Service, with an optional tray icon |
| Linux (Ubuntu, Debian, RHEL) | `.deb` / `.rpm` package, or a one-line install script | systemd service |
| macOS | `.pkg` installer | launchd service, with an optional menu-bar icon |
| Docker | `webguild/agent` image | Container |
| Developers | `pipx install webguild-agent` | Any of the above |

The installers bundle their own Python, so customers do not need Python installed.

**Setup takes one step:** the customer clicks *Add agent* in the dashboard, copies a one-time code, and runs `webguild-agent enroll ABCD-1234` (or pastes the code into the installer). The agent swaps the code for its own private token.

**What it does, by version:**

| Version | Feature | Alert when |
|---|---|---|
| v1 | Heartbeat every 60 s | Two heartbeats missed: "server or agent is down" |
| v1 | System health: CPU, memory, disk, uptime | Disk nearly full, machine restarted unexpectedly |
| v1 | Service watch: chosen services or processes (Nginx, MySQL, the app) | A watched service stops |
| v1 | Local URL check: the site as seen from the server itself | The app fails locally even though the server is up |
| v2 | File integrity: SHA-256 baseline of site folders | Files changed, new scripts in uploads, web-shell patterns |
| v2 | Log analysis: Nginx/Apache/IIS logs | Attacks, brute-force logins, scanners, floods |
| v2 | TLS and software inventory: OpenSSL version, OS updates pending | Outdated software, no post-quantum support |
| v3 | Optional blocking: ban attacking IPs through the local firewall | Customer must switch this on |

**Safety rules for the agent.** Customers are trusting us with their servers, so these are fixed rules, not features:

1. **Outbound only.** The agent never opens a port. It only makes HTTPS requests to our API.
2. **No remote commands.** The cloud cannot tell the agent to run anything. Even if our cloud were broken into, attackers could not take over customer machines through it.
3. **Least privilege.** It runs as its own limited user. On Windows that is a service account, not Administrator, except where a feature needs it and the customer turns it on.
4. **Data minimisation.** It sends hashes, counts and short summaries, never file contents, passwords or full logs.
5. **Signed updates.** Updates are signed by us and checked before installing. Windows builds are code-signed so they pass SmartScreen.
6. **Works offline.** If the internet is down it stores events locally in SQLite and sends them later.
7. **Revocable.** Each agent has its own token, and the customer can revoke it from the dashboard.

### 3. Pulse (inside the website)

For sites where nothing can be installed on the server. Pulse proves the website's own code is running, not just that a page loads.

| Type | For | How it works |
|---|---|---|
| Python middleware (`pip install webguild-pulse`) | Django, Flask, FastAPI apps | Two lines of setup; sends a heartbeat and basic error counts |
| Heartbeat URL | Any app, cron job or backup script, in any language | The job calls `https://pulse.webguild.../<id>` when it runs; if the call doesn't arrive on time, we alert ("backup didn't run last night") |
| JS snippet (later) | Static sites, Vercel, Netlify | Reports that pages load and scripts run in real browsers |
| WordPress plugin (later) | WordPress sites | Heartbeat, plugin versions, file changes |

The middleware and heartbeat URL are Python or language-neutral. The JS snippet and WordPress plugin are small by necessity in other languages, and come later.

### 4. Dashboard and alerts (cloud)

- A list of sites and agents, each with a green/amber/red status.
- Findings with plain-language fixes, and "mark as fixed" or "accept risk".
- A timeline of events and alerts per site.
- Alerts by email, WhatsApp and webhook (Slack, Discord, Teams), with repeat alerts grouped so customers aren't flooded.
- Weekly email summary and monthly PDF report (white-label on the Agency plan).
- Works on phones, so there is no separate mobile app in the first versions.

## Architecture

```mermaid
flowchart LR
    subgraph C[Customer side]
        S[Websites]
        AG[WebGuild Agent<br/>Windows, Linux, macOS]
        P[Pulse<br/>middleware, heartbeat URL]
    end
    subgraph W[WebGuild cloud]
        API[API<br/>FastAPI]
        DB[(PostgreSQL)]
        Q[Job queue<br/>in Postgres]
        WK[Scan workers<br/>Python asyncio]
        SCH[Scheduler]
        AL[Alerter<br/>email, WhatsApp, webhook]
        UI[Dashboard<br/>FastAPI + HTMX]
    end
    U[Customer<br/>browser or phone]
    SCH --> Q --> WK
    WK -- scans from outside --> S
    AG -- heartbeats, events over HTTPS --> API
    P -- heartbeats --> API
    API --> DB
    WK --> DB
    DB --> AL
    U --> UI --> API
    AL --> U
```

*Arrows into the cloud are all outbound connections from the customer side. Nothing connects into the customer's machines.*

**Technology choices** — chosen so one person can run it:

| Part | Choice | Why |
|---|---|---|
| Language | Python 3.12+ (cloud workers on the newest Python with OpenSSL 3.5+) | One language for cloud, agent and checks |
| API and dashboard | FastAPI, Jinja2 templates, HTMX | Dashboard stays in Python, with almost no JavaScript |
| Database | PostgreSQL (hosted, e.g. Supabase or a managed Postgres) | Reliable; also holds the job queue, so no extra services |
| Login | A proven library or hosted auth (e.g. Supabase Auth) | Don't build password handling yourself |
| Payments | Paystack (Mobile Money and cards, GHS) | Works for the first market |
| Email | A transactional email service (e.g. Resend, Postmark, Brevo) | Good delivery without running a mail server |
| WhatsApp | WhatsApp Business Platform through Meta or a provider | Needs business verification and has per-message costs |
| Scan workers | asyncio + aiohttp | Hundreds of sites per worker |
| Agent | Python, packaged with PyInstaller | Same `core` checks as the cloud |
| Hosting | One VPS or a simple platform (e.g. Hetzner, DigitalOcean, Render) to start | Cheap, enough for the first thousands of sites |

**Shared code is the key design decision.** The checks, finding format and severity rules live in one `core` package used by the cloud scanner, the agent, Pulse and the CLI. A check is written once and works everywhere.

**Repository layout**

```text
webguild/
├── packages/
│   ├── core/          # findings, severities, attack rules, shared checks
│   ├── scanner/       # outside checks (from the existing scanner design)
│   ├── agent/         # the installed agent
│   ├── pulse/         # Python middleware + heartbeat client
│   └── cli/           # `webguild` command for developers and self-hosters
├── cloud/
│   ├── api/           # FastAPI: accounts, sites, agents, ingest
│   ├── worker/        # scan and alert workers
│   ├── web/           # dashboard templates (Jinja2 + HTMX)
│   └── billing/       # Paystack, plan limits
├── installers/        # PyInstaller specs, Inno Setup, .deb/.rpm, .pkg, Docker
├── doc/
└── tests/
```

**Main data:** Organisation → Users, Sites (with domain verification), Agents (with tokens), Scans → Findings, Events (heartbeats, alerts), Subscription (plan, Paystack reference).

## Trust, safety and legal

- **Domain verification before deep scans.** Anyone can run a basic scan of any public URL (headers, SSL, like Mozilla Observatory). Exposed-file, port and Supabase checks run only after the customer proves ownership with a DNS TXT record or an uploaded file. This stops people using WebGuild to probe other people's sites.
- **Polite scanning.** Low request rates, a clear User-Agent (`WebGuildScanner/1.0 (+https://webguild…/scanner)`), and a page explaining what the scanner does and how to opt out.
- **Terms of service and acceptable-use policy** that forbid scanning sites you don't own.
- **Privacy policy** covering Ghana's Data Protection Act and GDPR for foreign customers. Store as little as possible.
- **Our own security.** WebGuild is a target, because it holds a list of everyone's weak spots. Use passkeys or 2FA for admin accounts, encrypt findings at rest, run regular backups and keep audit logs. We use WebGuild on WebGuild.

## Roadmap

Built by one person, so each phase ends with something usable. The weeks are estimates with
room for the business setup; the "done when" goal matters more than the date.

| Phase | Weeks | Build | Done when |
|---|---|---|---|
| 0. Start | 1 | Repo, `core` package, list of all my own sites | Every site I run is in one list |
| 1. Scanner | 1–3 | Outside checks with plain-language fixes; `webguild scan` CLI | I scan all my sites and fix what it finds |
| 2. Cloud + free plan | 4–9 | Accounts, add site, domain verification, scheduled scans, uptime checks, dashboard, email alerts, maintenance pause; public "scan your site" page; admin back office; company and data-protection registration | Free plan live; 10 outside users signed up |
| 3. Agent v1 + Pulse | 10–14 | Windows and Linux agent (heartbeat, health, services, local URL, Windows checks), enrol flow, tray icon; Python middleware; heartbeat URLs | Agent running on my own servers and 3 customer machines |
| 4. Paid plans | 15–18 | Paystack billing and billing rules, plan limits, PDF and white-label reports, WhatsApp alerts, cost sheet | First 5 paying customers |
| 5. Deeper protection | Month 5–7 | Agent v2 (file integrity, log analysis, inventory); macOS agent; vulnerability prioritiser with GitHub | Paying customers using agent v2 |
| Later | — | JS snippet, WordPress plugin, optional blocking, team roles, public API, public status pages for customers, AI explanations and WhatsApp assistant, French, a paid "fix it for me" service | Driven by what customers ask for |

The WAF reverse proxy and deception features from the original design are not on this roadmap. They sit in live traffic or need deep access to customer systems, which carries too much risk for a one-person service. Revisit them once there is a team, and build any WAF on a proven engine (Coraza or ModSecurity with the OWASP Core Rule Set) rather than from scratch.

## Technical requirements

Rules every part of the system must follow. They were added after reviewing the first draft.

| Requirement | Rule |
|---|---|
| **Customer data kept apart** | Every table carries the organisation ID, and every query filters by it through one shared helper. Tests try to read, change and delete another organisation's data and must get "not found". |
| **Our outage is not their outage** | Before sending a "silent agent" or "site down" alert, check that our own ingest and workers were healthy over that period. If they weren't, hold the alerts and recheck. |
| **Confirm before "down"** | A failed uptime check is retried after a short wait, and later from a second location, before an alert is sent. |
| **Scanner IP list** | Publish the scanner's IP addresses so customers can allow them in Cloudflare and firewalls. A refused request is reported as "blocked", not "down". |
| **Versioned API** | Agent and Pulse endpoints live under `/v1/`. Older agents keep working when the API changes. |
| **Light agent** | Under 50 MB of memory and near-zero CPU when idle. Uninstalling removes everything. |
| **Maintenance windows** | Customers can pause alerts for a site while they deploy. |
| **Windows checks in the agent** | Windows Defender status, pending Windows updates and the Event Log. |
| **Staging and test sites** | A staging copy of the cloud, automatic deploys, and deliberately broken test sites that prove each check works. |
| **Our own security** | WebGuild's dashboard must pass WebGuild's own scanner: strict headers, no third-party scripts, server-side sessions, CSRF protection. |

## Business and operations

| Area | What's needed | When |
|---|---|---|
| **Costs** | Monthly cost sheet: servers, email, WhatsApp per message, Paystack fees, code-signing certificate (about $200–400/year), domain. Work out the cost of each free user before setting prices. | Before paid plans |
| **Mobile Money renewals** | Confirm with Paystack whether Mobile Money can renew automatically. If not, sell prepaid months or years with payment reminders. | Before paid plans |
| **Billing rules** | Trial or not, failed payments (grace period), downgrades (which sites stay active), invoices and receipts, refunds, tax. | Before paid plans |
| **Company registration** | Register the business (needed for a full Paystack account) and register with Ghana's Data Protection Commission. | Before launch |
| **Getting customers** | A free public "scan your website" page that gives a grade people can share. First users: agencies you know and your existing clients. | Launch |
| **Free-plan abuse** | Email verification, one free account per person, rate limits on public scans. | Launch |
| **Support** | A help page for every finding, and a WhatsApp support line. | Launch |
| **Admin back office** | See customers, plans and problems; help them without editing the database by hand. | Launch |
| **Data rights** | Customers can export their data and delete their account. | Launch |
| **Status page** | A public status page for WebGuild itself. | Launch |
| **Backups** | Automatic database backups and at least one tested restore. | Launch |

## How we'll know it's working

| Measure | Target by end of phase 4 |
|---|---|
| My own sites monitored | 100% |
| Free sign-ups | 50 |
| Paying customers | 5 |
| False alarms | Under 1 in 10 alerts reported as wrong |
| Time from problem to alert (paid plans) | Under 5 minutes for downtime and silent agents |
| False "agent down" alerts caused by our own outages | Zero (see the outage rule under Technical requirements) |

## Risks

| Risk | What we do about it |
|---|---|
| Building too much before anyone uses it | Ship each phase; talk to users before building paid features |
| Agent security problem on customer machines | Outbound-only, no remote commands, signed updates, small code |
| False alarms make people ignore alerts | Test every check on real sites; let customers mute or accept findings |
| People misuse the scanner | Domain verification and acceptable-use terms |
| Windows blocks the installer (SmartScreen) | Buy a code-signing certificate before the public agent release |
| WebGuild goes down and nobody notices | Watch the cloud from a second, independent location |
| Solo founder: illness, burnout, no backup | Automate deploys and backups; write down how to run it; keep scope small |
| Competitors (Detectify, Sucuri, Mozilla Observatory) | Focus on local payment, WhatsApp, plain language and agencies |

## Open decisions

1. **Name.** "WebGuild" is the working name. "WebGuard" is already used by several products, so check this one before branding.
2. **Prices** in cedis for Pro and Agency, after talking to the first 10 businesses.
3. **Hosting** provider for the cloud.
4. **WhatsApp provider:** Meta directly or a reseller, depending on cost and setup time.
5. **Open source.** Should the agent be open source so customers can see what runs on their machines? That helps trust; the cloud stays closed.

## Related documents

- *WebGuard Project Documentation* — the technical design of the checks, attack rules, log analysis and integrity watching. It becomes the reference for the `core`, `scanner` and `agent` packages. Its CLI remains for developers and self-hosters.
- *Post-Quantum Cryptography for WebGuard* — source of the post-quantum TLS check (phase 1) and the rule that our own outbound connections use Python with OpenSSL 3.5+.

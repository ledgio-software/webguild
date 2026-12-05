# WebGuard — Project Documentation

Dec 4, 2026 · @Developer

## Overview

WebGuard is a Python toolkit for protecting websites you own. It catches misconfigurations before attackers find them, blocks common attacks as they happen, and raises an alert when a site's files change. It is written entirely in Python 3.11+ and works across mixed hosting: your own servers, shared hosting and cloud platforms.

**Goals**

- One tool and one config file covering every site you run.
- Safe defaults: watch and alert first, block only once you choose to.
- Easy to run with cron, systemd or Docker, with no extra services required.

**Non-goals**

- Replacing a managed WAF or CDN (Cloudflare, AWS WAF). WebGuard works alongside them.
- Attacking or scanning sites you do not own. Run the scanner only against your own domains and servers.

**The modules**

| Module | Command | What it does | Runs as |
| --- | --- | --- | --- |
| Site scanner | `webguard scan` | Checks uptime, SSL, security headers and strict CSP, cookie flags, exposed files, open ports, origin exposure and `security.txt` | Scheduled (cron) |
| Firewall (WAF) | `webguard waf` | Reverse proxy that blocks SQL injection, XSS, path traversal, command injection, scanners and floods | Always-on service |
| API and protocol guard | part of `webguard waf` | Blocks request smuggling, lints JWTs, validates OpenAPI schemas, per-endpoint quotas, stolen-session alerts | Inside the WAF |
| Log analyzer | `webguard logs` | Reads Nginx/Apache logs, flags attacking IPs and can ban them | Scheduled or always-on |
| File integrity watcher | `webguard integrity` | Hashes site files, reports changes and spots common web-shell patterns | Scheduled or always-on |
| Deception | `webguard deception` | Decoy paths, canary credentials, files and DB rows that alert on any touch | Inside the WAF + scheduled |
| Vulnerability prioritizer | `webguard vulns` | Ranks known vulnerabilities in your dependencies by CISA KEV, EPSS and exposure | Daily (cron) |
| Health monitor | `webguard health` | Alerts when any WebGuard sensor goes silent or is tampered with | Always-on, on a separate machine |

All modules share one attack-rule set, one alert system and one SQLite event store.

## Architecture

WebGuard is one Python package with eight modules on top of three shared parts: the attack rules, the event store and the alerter. Only the WAF sits in the live traffic path; the other modules watch from the side, so they cannot slow or break your sites.

```mermaid
flowchart LR
    V[Visitors<br/>browsers, bots] --> N[Nginx<br/>TLS termination] --> W[WAF + API guard<br/>rules, API, decoy paths] --> A[Your web app<br/>upstream server]
    subgraph SM[Side modules]
        S[Site scanner<br/>uptime, SSL, headers]
        L[Log analyzer<br/>flags and bans IPs]
        R[Attack rules<br/>rules.py, shared]
        I[Integrity watcher<br/>SHA-256 baseline]
        P[Vuln prioritizer<br/>KEV + EPSS ranking]
        D[Deception<br/>decoys, canary tokens]
        H[Health monitor<br/>watches all sensors]
    end
    S -. tests from outside .-> V
    N -- access logs --> L
    R -- matches requests --> W
    R --> L
    I -- hashes files --> A
    SM --> E[(Event store SQLite<br/>hash-chained, 400 days, off-host copy)]
    SM --> AL[Alerter<br/>console, webhook, email]
```

*WebGuard architecture: traffic path, eight modules, shared services*

Traffic flows left to right through Nginx and the WAF to your app. The WAF runs the API guard and decoy paths in-line. The side modules work out of the traffic path, and the health monitor checks that every other module is still reporting. All of them write to the same event store and alerter.

**Project layout**

```text
webguard/
├── pyproject.toml
├── Dockerfile
├── webguard.example.yaml
├── webguard/
│   ├── __init__.py
│   ├── __main__.py        # python -m webguard
│   ├── cli.py             # argparse commands
│   ├── config.py          # load YAML, apply defaults, expand ${ENV}
│   ├── storage.py         # SQLite event store
│   ├── alerts.py          # console, webhook, email
│   ├── rules.py           # shared attack signatures
│   ├── scanner.py         # site scanner
│   ├── waf.py             # WafEngine + aiohttp proxy
│   ├── logwatch.py        # log parser, detector, banner
│   ├── integrity.py       # baseline, check, watch
│   ├── apiguard.py        # smuggling, JWT, OpenAPI, quotas, sessions
│   ├── deception.py       # decoys and canary tokens
│   ├── vulnprio.py        # OSV + CISA KEV + EPSS ranking
│   ├── health.py          # heartbeats, log flow, self-integrity
│   └── helpers/
│       └── htaccess_ban.py
├── deploy/
│   ├── systemd/           # webguard-waf, -logs, -integrity units
│   ├── nginx/webguard.conf
│   └── cron.example
└── tests/
```

**Design principles**

- Each module's decision logic is a plain class with no I/O (`WafEngine`, `LogDetector`, `IntegrityDiff`), wrapped by thin code that does the networking and files. This keeps it easy to test.
- Nothing destructive happens by default: the WAF starts in monitor mode and bans need `--apply`.

## Threat model: how attackers work

Most attacks on small and mid-size websites are automated and follow the same five stages. Each WebGuard module is built to catch at least one stage, so an attack that gets past one layer is still seen by another.

**What the 2025–2026 incident data changes**

The research behind this design (see Sources) draws on the 2026 Verizon DBIR and Mandiant M-Trends 2026. Five findings shape WebGuard:

| Finding | Reported figure | What WebGuard does about it |
| --- | --- | --- |
| Exploiting internet-facing software is now the top way in | 31% of breaches (DBIR, up from 20%); 32% in M-Trends, #1 for six years | Scanner shrinks exposed surface; WAF virtual-patches common payloads; prioritizer patches what is actually exploited first |
| Attackers exploit before patches exist and move in seconds | Mean time to exploit about −7 days; access hand-offs as fast as 22 seconds | Automated bans and blocks in seconds, no human in the loop for clear-cut attacks |
| Most escalation uses no CVE at all | 83% of privilege-escalation incidents involved no CVE | API guard checks auth tokens and sessions; integrity and deception catch misuse of valid access |
| Intruders stay hidden for weeks or months | Median dwell time 14 days; espionage cases averaged 122 days | Event store keeps 400 days, hash-chained so tampering is detectable |
| Attackers blind defenders before the final blow | New ATT&CK tactic "Defense Impairment" (TA0112) | Health monitor alerts when any WebGuard sensor goes silent |

Real attacks also skip or repeat stages, and some start inside with bought or stolen credentials. Treat the lifecycle below as a map, not a fixed sequence. The Unified Kill Chain and MITRE ATT&CK model this more precisely and are what WebGuard's rule IDs will be tagged with (roadmap).

**The attack lifecycle**

1. **Reconnaissance.** Bots sweep the internet for open ports, server versions, CMS names and forgotten files such as `.env`, `.git/` and backups. *Countered by:* scanner (find your own leaks first), WAF rule RECON-1 and SCAN-1, log analyzer 404 threshold.
2. **Find a weakness.** Automated tools send thousands of probe requests to every form field and URL parameter, testing for injection, traversal and weak logins. *Countered by:* WAF rules, rate limiting, log analyzer attack-payload threshold.
3. **Exploit.** A probe that gets an unusual response (a database error, a file's contents, a successful login) is followed up to read data or run code. *Countered by:* WAF block mode, secure app code, scanner findings fixed in advance.
4. **Persist.** The attacker uploads a web shell or edits a page so they can come back, often hidden in an uploads folder. *Countered by:* integrity watcher (new scripts, changed files, web-shell patterns).
5. **Profit.** Stolen data, spam pages, crypto-miners, card skimmers in checkout pages, or the server joining a botnet. *Countered by:* integrity alerts on changed JS/PHP, alerts on outbound traffic spikes (roadmap).

**Common attacks, how they work, and how to stop them**

| Attack | How it works | What it looks like in traffic and logs | WebGuard defence | Fix in your app |
| --- | --- | --- | --- | --- |
| Broken access control / IDOR (OWASP A01:2025, API1) | A logged-in user changes an ID in the URL or JSON and reads someone else's data | Valid requests, one session walking through many sequential object IDs | API guard: per-session ID-enumeration detection; this attack looks like normal traffic, so the app fix is essential | Check object ownership on the server for every request |
| Mass assignment (API3) | Extra fields such as `"role": "admin"` are added to a JSON body and saved | JSON bodies with fields the client never normally sends | API guard: OpenAPI schema validation rejects unknown fields | Allow-list writable fields per endpoint |
| SQL injection (A05:2025) | Input is pasted into a database query, so special characters change the query's meaning | Quotes, `UNION SELECT`, `OR 1=1`, `SLEEP(` in parameters; sudden 500 errors | WAF SQLI rules; log analyzer | Parameterised queries; map sort columns to a server-side allow-list; hide raw DB errors |
| Cross-site scripting (XSS) | Input is echoed into a page without escaping, so the browser runs attacker script | `<script`, `onerror=`, `javascript:` in parameters or form posts | WAF XSS rules; scanner strict-CSP check | Auto-escaping templates; strict CSP with nonces, `strict-dynamic` and Trusted Types |
| Path traversal / file inclusion | A file name from the user is used to open files, so `../` walks out of the folder | `../`, `%2e%2e%2f`, `/etc/passwd` in URLs | WAF TRAV rules | Map IDs to files server-side, never open user-supplied paths |
| Command injection | Input reaches a shell command | `;`, `\|`, `` ` ``, `$(` followed by commands like `wget` | WAF CMDI-1 | Avoid the shell; use argument lists and allow-lists |
| SSRF (now part of A01:2025) | The server is tricked into fetching an attacker-chosen URL, often the cloud metadata service | Parameters containing URLs, `169.254.169.254`, `localhost`, internal IPs | WAF rule SSRF-1 | Allow-list outbound destinations; require IMDSv2 on cloud VMs |
| HTTP request smuggling (CWE-444) | Front proxy and back-end disagree where a request ends, so a hidden second request slips past checks | Requests with both `Content-Length` and `Transfer-Encoding`, or malformed/duplicate headers | API and protocol guard rejects ambiguous requests and closes the connection | HTTP/2 end to end; no HTTP/1.1 downgrade |
| JWT and OAuth abuse | Forged tokens via `alg: none`, RS256→HS256 confusion, or attacker-supplied keys (`jku`, `jwk`, `kid`); loose `redirect_uri` leaks login codes | Tokens with unexpected `alg` or key headers; OAuth callbacks to odd redirect URLs | API guard JWT lint (RFC 8725) | Hard-coded algorithm allow-list; exact `redirect_uri` match; PKCE and `state` |
| Brute force and credential stuffing | Bots try leaked password lists against login pages | Many POSTs to `/wp-login.php`, `/login`, `/xmlrpc.php` from one IP or many | Rate limit; log analyzer brute-force threshold and bans | Phishing-resistant MFA (passkeys/FIDO2) for admins, lockout, disable XML-RPC if unused |
| Session theft (AiTM phishing, infostealers) | A phishing proxy relays password and MFA code, then steals the session cookie | The same session cookie suddenly used from a new IP and browser | API guard session-anomaly alert; scanner cookie checks | FIDO2/passkeys (bound to your real domain, so phishing proxies fail); short session lifetimes |
| Exposed secrets | Config files, `.git` folders or backups are left in the web root | Requests for `/.env`, `/.git/HEAD`, `/backup.zip` | Scanner EXP-1; WAF RECON-1; deception decoys | Keep secrets outside the web root; deny dotfiles in Nginx |
| Malicious file upload | An upload form accepts a script, which the server then runs | POST to an upload URL, then GET to a new `.php` file in uploads | Integrity watcher (new script in uploads) | Check file type by content, store outside web root, disable script execution in upload folders |
| Vulnerable plugins / old software | Known bugs are exploited at scale, often before or within days of a patch | Requests to specific plugin paths, version banners | Prioritizer (KEV + EPSS); scanner HDR-6; WAF virtual patching | Patch by real-world exploitation, remove unused plugins, keep an SBOM |
| Origin bypass | Attackers find the server's real IP and skip the CDN/WAF entirely | Direct-to-IP requests without the CDN's headers | Scanner ORIGIN-1 checks whether the origin answers directly | Firewall the origin so it accepts only the WAF/CDN, or use mTLS |
| Floods and abusive bots | Many requests overwhelm the app or scrape content | One IP or a small range sending hundreds of requests a minute | WAF rate limit; per-endpoint quotas; log analyzer flood threshold | CDN with DDoS protection for large attacks; caching |
| Blinding the defender | Attackers stop logging, kill security agents, or delete logs before the main attack | Log files stop growing, services stop, event gaps | Health monitor; off-host event copies | Send logs off the server; protect the security tooling's own files |

**Studying attacks safely**

To learn how attacks behave and turn that into better rules, observe them in places you control:

- **Read your own logs.** Run `webguard logs scan` on a week of real logs. Internet-facing sites receive probes every day, and these are the attacks you actually face.
- **Build a practice lab.** Run deliberately vulnerable training apps such as OWASP Juice Shop or DVWA in a local VM or container with no internet exposure. Attack them with a scanner, watch what WebGuard logs, and tune the rules.
- **Add decoy paths.** Paths that no real user ever visits (for example `/wp-admin` on a non-WordPress site) are a clear sign of a bot. Add them to `sensitive_paths` and treat any hit as reconnaissance.
- **Follow trusted references.** The OWASP Top 10 lists the most common web risks, and MITRE ATT&CK maps attacker techniques. Both are good sources for new rules.

**Turning an observed attack into a defence**

1. Find the request in the event store or logs and note the parameter and the pattern.
2. Add a test case to `tests/test_rules.py` with the attack string, plus normal requests that must still pass.
3. Add or adjust a rule in `rules.py` until the tests pass.
4. Deploy in monitor mode, check for false positives for a few days, then enforce.
5. Fix the root cause in the app as well. A WAF rule is a safety net, not the fix.

## Defence layers

WebGuard covers the web-facing part of a five-layer defence. The other parts need your code, your hosting setup or other tools. The layers come from your research, which aligns them with NIST CSF 2.0 and the MITRE D3FEND countermeasure tactics (Harden, Detect, Isolate, Deceive and others).

| Layer | Goal | WebGuard covers | You still need |
| --- | --- | --- | --- |
| 1. Secure-by-design code | Remove whole bug classes before deploy | Scanner checks for a strict CSP; prioritizer reads your dependency lists | Parameterised queries, auto-escaping templates, server-side authorization; SAST, secret scanning and SCA in CI; memory-safe languages for any native code |
| 2. Web, API and edge perimeter | Filter bad traffic and lock the origin | WAF, API and protocol guard, rate limits, scanner origin-exposure and header checks | A CDN/WAF for large DDoS; origin firewall or mTLS; HTTP/2 end to end |
| 3. Identity and blast radius | Stop stolen access from spreading | Brute-force bans, JWT lint, session-anomaly alerts | Passkeys/FIDO2 for all admin accounts with safe recovery; least-privilege DB and server users; IMDSv2 and locked-down containers on cloud hosts |
| 4. Telemetry, deception and fast response | See what got past, even if the attacker tries to hide | Event store (400 days, hash-chained), deception decoys, health monitor, automatic bans | Endpoint/EDR on servers you own; off-site log copies |
| 5. Prioritized fixes and validation | Fix what attackers actually exploit and keep testing | Prioritizer (CISA KEV + EPSS + exposure); `security.txt` check | Regular restore drills from offline backups; periodic penetration tests; a vulnerability disclosure policy |

Out of scope for WebGuard: Active Directory hardening, Kubernetes cluster security, endpoint EDR and exploit mitigations for C/C++ code. Your research covers these in depth. Treat them as separate projects if you run that kind of infrastructure.

## Installation

WebGuard needs Python 3.11 or newer and two third-party packages, `aiohttp` and `PyYAML`. Everything else (hashing, SSL, SMTP, SQLite) comes from the standard library.

**Requirements**

| Item | Version | Needed for |
| --- | --- | --- |
| Python | 3.11+ | Everything |
| aiohttp | 3.9+ | WAF proxy, async scanner |
| PyYAML | 6.0+ | Config file |
| pytest, pytest-asyncio | latest | Running the tests (dev only) |
| ufw or iptables | any | Optional: auto-banning IPs on Linux servers |

**Install**

```bash
git clone https://github.com/<you>/webguard.git
cd webguard
python3 -m venv .venv
source .venv/bin/activate
pip install -e .            # add [dev] for test tools
webguard init               # writes webguard.yaml
```

Edit `webguard.yaml` to list your sites, then run `webguard scan` for a first report.

**Docker**

```bash
docker build -t webguard .
docker run --rm -v $PWD/webguard.yaml:/app/webguard.yaml webguard scan
```

## Configuration reference

All settings live in one YAML file, `webguard.yaml` by default (override with `-c PATH`). Any key you leave out falls back to the default shown here. Secrets such as SMTP passwords can be given as `${ENV_VAR}` and are read from the environment.

```yaml
sites:
  - name: shop
    url: https://shop.example.com
    scan_ports: true          # only for servers you control
  - name: blog
    url: https://blog.example.com
    scan_ports: false         # shared hosting: skip port checks

alerts:
  min_severity: medium        # info | low | medium | high | critical
  console: true
  webhook_url: ${WEBGUARD_WEBHOOK}   # Slack, Discord or Teams
  email:
    enabled: false
    smtp_host: smtp.example.com
    smtp_port: 587
    username: alerts@example.com
    password: ${WEBGUARD_SMTP_PASSWORD}
    to: [you@example.com]

storage:
  db_path: /var/lib/webguard/webguard.db

scanner:
  timeout_seconds: 10
  ssl_warn_days: 21
  ports: [21, 22, 23, 25, 3306, 5432, 6379, 9200, 11211, 27017]
  sensitive_paths: [/.env, /.git/HEAD, /.svn/entries, /wp-config.php.bak,
                    /phpinfo.php, /server-status, /backup.zip, /.DS_Store]

waf:
  listen: 0.0.0.0:8080
  upstream: http://127.0.0.1:8000
  mode: monitor               # monitor = log only, block = enforce
  trust_forwarded_for: false  # true only behind a trusted proxy/CDN
  max_body_inspect_bytes: 65536
  rate_limit: {requests: 120, per_seconds: 60}
  ban_after_violations: 5
  ban_seconds: 900
  allowlist: [127.0.0.1/32]
  blocklist: []
  disabled_rules: []          # e.g. [XSS-3]

logwatch:
  files: [/var/log/nginx/access.log]
  format: combined            # combined | common | json
  window_seconds: 300
  thresholds:
    attack_hits: 3
    not_found: 40
    auth_attempts: 10
    requests: 600
  auth_paths: [/wp-login.php, /xmlrpc.php, /login, /admin]
  ban_command: "ufw insert 1 deny from {ip}"
  unban_command: "ufw delete deny from {ip}"
  ban_seconds: 3600

integrity:
  paths: [/var/www/shop, /var/www/blog]
  exclude: ["*.log", "cache/*", "wp-content/uploads/*/thumbs/*"]
  watch_interval_seconds: 300
```

**Settings added from the research**

```yaml
sites:
  - name: shop
    url: https://shop.example.com
    origin_ip: 198.51.100.20     # checked by ORIGIN-1
    deps: [/var/www/shop/requirements.txt]   # read by the prioritizer

storage:
  retention_days: 400           # long dwell times need long history
  hash_chain: true              # tamper-evident event log
  offhost:
    syslog: tcp://logs.example.net:6514     # TLS syslog copy

apiguard: {}                    # see the API and protocol guard section

deception:
  decoy_paths: [/wp-admin, /admin-old/, /phpmyadmin/]
  canary_listener: https://canary.example.net/hit
  rotate_days: 90
  ban_on_critical: true

vulns:
  feeds_refresh_hours: 24
  epss_threshold: 0.10

health:
  heartbeat_seconds: 60
  missed_heartbeats: 2
  synthetic_waf_probe: true
```

Add `3389` and `5900` to `scanner.ports` to enable PORT-2.

**Key notes**

| Key | Default | Notes |
| --- | --- | --- |
| `alerts.min_severity` | medium | Findings below this level are only shown in reports, not sent as alerts |
| `waf.mode` | monitor | Start in monitor mode for a week, review false positives, then switch to block |
| `waf.trust_forwarded_for` | false | When true, the client IP comes from `X-Forwarded-For`; enable only behind your own proxy or CDN, or attackers can spoof IPs |
| `logwatch.ban_command` | none | `{ip}` is replaced with a validated IP address; nothing runs unless you pass `--apply` |
| `sites[].scan_ports` | false | Port checks are off by default; turn on only for hosts you own |

## Module: Site scanner

The scanner (`webguard/scanner.py`) checks every site in `sites` and returns a list of findings, each with a site, check ID, severity and message. It runs sites in parallel with `asyncio` and is meant to run on a schedule, for example every hour from cron.

**Checks**

| ID | Check | Raises | Severity |
| --- | --- | --- | --- |
| UP-1 | Site responds | No response, timeout or 5xx status | critical |
| UP-2 | Response time | Slower than 3 s | low |
| TLS-1 | HTTPS in use | Site listed with `http://` | high |
| TLS-2 | HTTP redirects to HTTPS | Plain HTTP serves content | medium |
| TLS-3 | Certificate valid | Verify failure (expired, wrong host, self-signed) | critical |
| TLS-4 | Certificate expiry | Fewer than `ssl_warn_days` left | high (under 7 days: critical) |
| HDR-1 | Strict-Transport-Security | Missing or `max-age` under 6 months | medium |
| HDR-2 | Content-Security-Policy present | Missing | medium |
| CSP-1 | CSP is strict | No per-response nonce or hash with `strict-dynamic`; `unsafe-inline` or wildcard hosts in `script-src`; missing `object-src 'none'`, `base-uri 'none'` or `frame-ancestors`; nonce repeated across two requests | medium |
| CSP-2 | Trusted Types | No `require-trusted-types-for 'script'` | low |
| HDR-3 | X-Content-Type-Options | Not `nosniff` | low |
| HDR-4 | Clickjacking protection | No X-Frame-Options and no CSP `frame-ancestors` | medium |
| HDR-5 | Referrer-Policy, Permissions-Policy | Missing | low |
| HDR-6 | Version leaks | `Server` header with a version, or `X-Powered-By` present | low |
| CK-1 | Cookie flags | Set-Cookie without `Secure`, `HttpOnly` or `SameSite` | medium |
| EXP-1 | Exposed sensitive files | A path in `sensitive_paths` returns real content | high (`.env`, `.git`: critical) |
| PORT-1 | Open service ports | A database or admin port accepts connections from the internet | high |
| PORT-2 | Remote-access exposure | RDP (3389), VNC (5900) or a VPN admin portal reachable from the internet | high |
| ORIGIN-1 | Origin bypass | The site's origin IP (set in `origin_ip`) serves the site directly, skipping the CDN/WAF | high |
| SEC-1 | security.txt (RFC 9116) | `/.well-known/security.txt` missing, no `Contact`, or `Expires` more than a year away or past | low |
| OIDC-1 | Identity provider config | `/.well-known/openid-configuration` advertises `none` as a signing algorithm or implicit flow | medium |

**How exposed-file checks avoid false alarms**

Many sites answer every unknown URL with a 200 page (a "soft 404"). Before checking `sensitive_paths`, the scanner requests a random path and saves the response body. A sensitive path counts as exposed only if it returns 200 and its body differs from that soft-404 page. It must also match a content signature where one exists: `ref:` for `.git/HEAD`, `KEY=value` lines for `.env`.

**Usage**

```bash
webguard scan                       # all sites, table output
webguard scan --site shop           # one site
webguard scan --json report.json    # machine-readable report
webguard scan --fail-on high        # exit code 1 if any high/critical finding (for CI)
```

**Sample output**

```text
SITE  CHECK   SEVERITY  MESSAGE
shop  TLS-4   high      Certificate expires in 12 days (2026-12-16)
shop  HDR-2   medium    Content-Security-Policy header missing
blog  EXP-1   critical  /.env is publicly readable
blog  HDR-6   low       Server header reveals version: nginx/1.18.0
```

## Module: Firewall (WAF) reverse proxy

The WAF (`webguard/waf.py`) is an `aiohttp` reverse proxy placed between visitors and your web app. It inspects each request, forwards clean ones to `upstream`, and answers bad ones with 403 (blocked) or 429 (rate limited). The decision logic lives in a pure `WafEngine` class with no network code, so it can be unit-tested directly.

**Request pipeline**

Each request passes these steps in order and stops at the first one that rejects it:

1. **Resolve client IP.** Use the socket peer address, or the first `X-Forwarded-For` entry when `trust_forwarded_for` is on.
2. **Allowlist.** IPs or CIDR ranges in `allowlist` skip all checks.
3. **Blocklist and bans.** Return 403 if the IP is in `blocklist` or has an active ban.
4. **Rate limit.** A sliding window per IP; over `requests` in `per_seconds` returns 429 with a `Retry-After` header.
5. **Inspect.** Run the attack rules over the URL-decoded path, query string, the first `max_body_inspect_bytes` of text bodies (form, JSON, XML), and the User-Agent.
6. **Decide.** In `block` mode a match returns 403 with a request ID; in `monitor` mode it is only logged. Every match counts as a violation, and `ban_after_violations` within 10 minutes bans the IP for `ban_seconds`.
7. **Forward.** Strip hop-by-hop headers, add `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Request-ID`, and stream the upstream response back.

Between steps 4 and 5, the API and protocol guard runs its checks (smuggling, JWT, schema, quotas, session anomalies), and deception decoy paths are answered. Both are described in their own sections below.

**Attack rules** (`webguard/rules.py`, shared with the log analyzer)

| Rule | Category | Detects |
| --- | --- | --- |
| SQLI-1 | SQL injection | `UNION ... SELECT` |
| SQLI-2 | SQL injection | Tautologies such as `' OR 1=1` |
| SQLI-3 | SQL injection | A quote followed by a comment (`'--`, `'#`, `'/*`) |
| SQLI-4 | SQL injection | Time-based probes: `SLEEP(`, `BENCHMARK(`, `pg_sleep(`, `WAITFOR DELAY` |
| SQLI-5 | SQL injection | Stacked queries: `; DROP`, `; DELETE`, `; UPDATE` |
| XSS-1 | Cross-site scripting | `<script` tags |
| XSS-2 | Cross-site scripting | Event handlers such as `onerror=`, `onload=` |
| XSS-3 | Cross-site scripting | `javascript:` URLs |
| XSS-4 | Cross-site scripting | `<iframe`, `<svg`, `<object`, `<embed` |
| TRAV-1 | Path traversal | `../` and `..\` |
| TRAV-2 | Path traversal | `/etc/passwd`, `C:\Windows` |
| CMDI-1 | Command injection | Shell separators followed by commands (`; cat`, \` |
| RECON-1 | Reconnaissance | Requests for `.env`, `.git/`, `.htpasswd`, `phpinfo.php` |
| SCAN-1 | Scanner tool | User-Agents of sqlmap, nikto, nmap, wpscan, nuclei and similar |

Inputs are URL-decoded up to twice and null bytes are removed before matching, so simple encoding tricks like `%2527` do not slip through. Rules are plain regular expressions in one list, so adding a rule means adding one line.

**Logging**

Every block, rate-limit and ban is written as one JSON line to the event store and to stdout:

```json
{"ts": "2026-12-04T10:40:12Z", "ip": "203.0.113.9", "action": "block", "rules": ["SQLI-1"], "method": "GET", "path": "/products?id=1 UNION SELECT", "request_id": "9f2c1a"}
```

**Usage**

```bash
webguard waf                  # uses waf.mode from config
webguard waf --mode block     # override mode
```

**Limitations**

- WebSocket upgrades are passed through without inspection.
- Signature rules catch common attacks, not every attack. Keep your apps patched.
- Bans and rate-limit counters live in memory and reset on restart; bans are also saved to the event store and reloaded at startup.

## Module: Log analyzer

The log analyzer (`webguard/logwatch.py`) reads web server access logs, groups requests by IP, and flags IPs whose behaviour crosses a threshold within `window_seconds`. It catches attackers that reach sites the WAF does not sit in front of, such as shared hosting where you can only download logs.

**Supported formats**

| Format | Source | Example line start |
| --- | --- | --- |
| `combined` | Nginx and Apache default | `203.0.113.9 - - [04/Dec/2026:10:40:12 +0000] "GET /x HTTP/1.1" 404 ...` |
| `common` | Apache without referrer/agent | Same, without the last two quoted fields |
| `json` | Nginx `log_format` with `escape=json`, cloud load balancers | One JSON object per line with `ip`, `time`, `method`, `path`, `status`, `ua` |

Lines that do not parse are counted and skipped, never fatal.

**Detections** (per IP, per sliding window)

| Detection | Counts | Default threshold | Severity |
| --- | --- | --- | --- |
| Attack payloads | Requests matching any attack rule | 3 | high |
| Path scanning | 404 responses | 40 | medium |
| Brute force | POSTs to any of `auth_paths` | 10 | high |
| Flooding | All requests | 600 | medium |
| Scanner tool | Requests with a scanner User-Agent | 1 | medium |

**Auto-ban**

When an IP crosses a threshold, WebGuard records an offender with its reasons and sends an alert. If `ban_command` is set and you pass `--apply`, it runs that command with `{ip}` replaced. Safety rules:

- The IP is validated with Python's `ipaddress` module before use, and the command runs with an argument list (`shlex.split`, no shell), so log content cannot inject commands.
- Allowlisted IPs and private ranges are never banned.
- Each ban expires after `ban_seconds`; `unban_command` runs automatically when it does.
- Without `--apply` it is a dry run that prints the commands it would run.

**Usage**

```bash
webguard logs scan /var/log/nginx/access.log      # one-off report
webguard logs scan downloaded-access.log.gz       # .gz files work too
webguard logs follow                              # tail files in config, alert live
webguard logs follow --apply                      # ...and ban offenders
webguard logs bans                                # list active bans
webguard logs unban 203.0.113.9
```

`follow` handles log rotation by noticing when the file's inode changes or its size shrinks, then reopening it.

## Module: File integrity watcher

The integrity watcher (`webguard/integrity.py`) records a SHA-256 baseline of every file under `integrity.paths`. It then reports anything that changes, so defacements, injected scripts and dropped web shells show up within one check interval.

**What it records per file:** path, SHA-256 hash, size, permission bits and modification time. The baseline is stored in the SQLite event store, not next to the site files, so an attacker who changes a site file cannot also quietly rewrite the baseline in the same folder.

**What it reports**

| Change | Severity | Notes |
| --- | --- | --- |
| File modified | medium | Hash differs from baseline |
| File added | low | Raised to high if it is a script (`.php`, `.phtml`, `.py`, `.cgi`, `.jsp`) inside an uploads or cache folder |
| File removed | medium |  |
| Permissions changed | medium | High if a file became world-writable |
| Suspicious content | critical | New or modified script matches a web-shell pattern (below) |

**Web-shell patterns** checked in new or changed script files:

- `eval(base64_decode(`, `eval(gzinflate(`, `eval(str_rot13(`
- `assert($_POST`, `assert($_GET`, `system($_`, `shell_exec($_`, `passthru($_`
- `preg_replace` with the `/e` modifier
- Very long lines (over 5,000 characters) of base64 or hex in a PHP or JS file

**Usage**

```bash
webguard integrity init         # create the baseline (run on a known-clean site)
webguard integrity check        # compare once, alert on changes
webguard integrity watch        # check every watch_interval_seconds
webguard integrity accept       # after a legitimate deploy: make current state the new baseline
webguard integrity accept --path /var/www/shop/index.php   # accept one file
```

Run `integrity accept` as the last step of your deploy script so your own releases do not cause alerts.

## Module: API and protocol guard

The API guard (`webguard/apiguard.py`) runs inside the WAF process, after the rate limit and before the attack rules. It covers attacks that pass signature rules because every request is syntactically valid. Each check can be turned on per site, and each starts in monitor mode like the WAF.

| Check | ID | What it does | Action |
| --- | --- | --- | --- |
| Request smuggling guard | PROTO-1 | Rejects requests with both `Content-Length` and `Transfer-Encoding`, more than one of either, a `Transfer-Encoding` other than exactly `chunked`, or whitespace and control characters in header names | 400 and close the connection |
| Header normalization | PROTO-2 | Rebuilds headers in a clean form before forwarding, so the app and the WAF read the same request | Always on |
| JWT lint (RFC 8725) | JWT-1 | Decodes (never trusts) bearer tokens and flags `alg: none`, any algorithm outside `allowed_algs`, and `jku`, `jwk`, `x5u` or path-like `kid` headers | 401 in block mode |
| OAuth callback check | OAUTH-1 | On configured callback paths, requires a `state` parameter and an exact `redirect_uri` match | 400 in block mode |
| OpenAPI schema validation | API-1 | Loads your OpenAPI 3 file and rejects unknown paths, wrong methods, wrong types and unexpected JSON fields (blocks mass assignment) | 400 in block mode |
| Per-endpoint quotas | API-2 | Separate rate limits for expensive or sensitive endpoints (login, search, checkout, password reset) | 429 |
| ID enumeration detection | API-3 | Flags one session requesting many different object IDs on the same route in a short time (a sign of IDOR/BOLA probing) | Alert; ban after threshold |
| Session anomaly | SESS-1 | Remembers the IP range and browser fingerprint first seen with each session cookie; alerts when the same cookie suddenly appears from a different network and browser (stolen-session sign) | Alert; optional block |
| SSRF guard | SSRF-1 | Flags parameters that contain URLs pointing at internal addresses (`127.0.0.1`, `10.x`, `169.254.169.254`, `localhost`) | 403 in block mode |

WebGuard only flags or blocks at the edge. Your app must still verify JWT signatures with a fixed algorithm and check object ownership on every request, because the guard cannot know who owns what.

**Example config**

```yaml
apiguard:
  sites:
    shop:
      openapi: /etc/webguard/shop-openapi.yaml
      jwt: {allowed_algs: [RS256]}
      oauth_callbacks:
        - path: /auth/callback
          redirect_uris: [https://shop.example.com/auth/callback]
      quotas:
        - {path: /login, requests: 10, per_seconds: 300}
        - {path: /api/search, requests: 30, per_seconds: 60}
      id_enumeration: {distinct_ids: 50, per_seconds: 120}
      session_cookie: sessionid
```

## Module: Deception

The deception module (`webguard/deception.py`) plants decoys that no real user or process ever touches, so any interaction is a high-confidence alert. It turns the attacker's need to explore into an early warning.

| Decoy | Where | Triggered when | Severity |
| --- | --- | --- | --- |
| Decoy paths | WAF answers configured paths (for example `/wp-admin` on a non-WordPress site, `/admin-old/`) with a believable page | Any request | low (public bots hit these constantly; used to tag recon IPs) |
| Canary credentials | A fake `.env` or config file inside the server (not the web root) holding unique fake API keys and DB passwords | The fake password is tried on your login, or the fake key reaches the canary listener | critical |
| Canary files | Files named like backups (`customers-2026.csv`) in server folders | Read, as seen by the integrity watcher's access audit or Linux `auditd` | high |
| Decoy database rows | A fake admin user or customer row in your DB | Its email or username appears in any login attempt or outgoing request | critical |
| Hidden form fields | An invisible honeypot field on login and signup forms | The field is filled in (bots fill every field) | medium |

**Rules from the research**

- Put the high-value decoys (credentials, files, DB rows) inside your systems first, not on the public internet, so the alerts are not drowned in scanner noise.
- Rotate decoys every few months so they stay believable.
- An IP that touches a critical decoy is banned at once and all its recent events are attached to the alert.

```bash
webguard deception plant          # generate canary keys, files and fake .env
webguard deception list           # show active decoys and last trigger
webguard deception rotate
```

## Module: Vulnerability prioritizer

The prioritizer (`webguard/vulnprio.py`) answers one question: which known vulnerabilities in your sites should you fix first? Your research found that sorting by CVSS score alone fails. Most new CVEs in 2026 had no NVD CVSS v3 score, and some exploited CVEs scored below 7.0. So the prioritizer ranks by real-world exploitation instead.

**Inputs**

- Dependency files per site: `requirements.txt`, `poetry.lock`, `package-lock.json`, `composer.lock`, or a CycloneDX/SPDX SBOM.
- WordPress core, plugin and theme versions, read with WP-CLI where available.
- Internet exposure from the scanner: is the site public, which paths are reachable.

**Data sources:** OSV.dev (matches package versions to known vulnerabilities), the CISA Known Exploited Vulnerabilities (KEV) catalog, and FIRST EPSS (the estimated chance a CVE is exploited in the next 30 days). Feeds are cached locally and refreshed daily.

**Priority rules**

| Priority | Condition | Target fix time |
| --- | --- | --- |
| P1 | In CISA KEV and on an internet-facing site | 3 days |
| P2 | EPSS 10% or higher, or in KEV on an internal system | 14 days |
| P3 | CVSS 7.0 or higher with no exploitation signal | 30 days |
| P4 | Everything else | Next routine update |

KEV and EPSS are used together because neither is enough alone: per your research, about a quarter of KEV entries score under 10% on EPSS. While a P1 fix is being tested, the prioritizer suggests a temporary WAF rule (virtual patch) where the attack pattern is known.

```bash
webguard vulns scan               # rank all sites
webguard vulns scan --site shop --json vulns.json
```

## Module: Health monitor

The health monitor (`webguard/health.py`) watches WebGuard itself. Attackers increasingly switch off logging and security tools before the main attack (ATT&CK "Defense Impairment"). A silent sensor must therefore raise an alert, not just stop reporting.

| Check | Alert when |
| --- | --- |
| Heartbeats | Any module (WAF, logs, integrity, deception) misses two heartbeats (default 60 s each) |
| Log flow | A watched access log has not grown for longer than its normal quiet period, or shrank without a rotation |
| WAF path | A synthetic test request through the WAF is not answered or is not blocked as expected |
| Self-integrity | WebGuard's own code, config or systemd units change (they are always in the integrity baseline) |
| Event-chain | The hash chain in the event store breaks, meaning records were edited or deleted |
| Off-host copy | Events stop arriving at the remote syslog or webhook receiver |

The monitor should run on a different machine from the servers it watches, such as the central scanner box. An attacker who takes over one web server then cannot silence both the sensor and the alarm.

```bash
webguard health status            # current state of every module
webguard health watch             # run the monitor continuously
```

## Alerts

All modules send findings through one `Alerter` (`webguard/alerts.py`). It forwards anything at or above `alerts.min_severity` to every enabled channel. Repeat alerts for the same site, check and IP are suppressed for 1 hour, so a long attack does not flood your inbox.

| Channel | Config | Format |
| --- | --- | --- |
| Console | `alerts.console: true` | Coloured line on stdout (also captured by systemd/journald) |
| Webhook | `alerts.webhook_url` | JSON POST with both `text` (Slack, Teams) and `content` (Discord) keys |
| Email | `alerts.email.*` | Plain-text email via SMTP with STARTTLS |

A failed channel is logged and does not stop the others. Run `webguard alert test` to send a test message to every channel.

## CLI reference

Global options: `-c, --config PATH` (default `webguard.yaml`), `-v, --verbose`, `--version`.

| Command | What it does |
| --- | --- |
| `webguard init` | Write a starter `webguard.yaml` |
| `webguard scan [--site NAME] [--json FILE] [--fail-on SEVERITY]` | Run the site scanner |
| `webguard waf [--mode monitor\|block]` | Start the WAF reverse proxy (includes the API guard and decoy paths) |
| `webguard logs scan FILE...` | Analyze log files once |
| `webguard logs follow [--apply]` | Watch configured logs live; ban offenders with `--apply` |
| `webguard logs bans` | List active bans |
| `webguard logs unban IP` | Remove a ban |
| `webguard integrity init` | Create the file baseline |
| `webguard integrity check` | Compare files with the baseline once |
| `webguard integrity watch` | Compare on an interval |
| `webguard integrity accept [--path FILE]` | Accept current files as the new baseline |
| `webguard deception plant \| list \| rotate` | Create, show or rotate decoys and canary tokens |
| `webguard vulns scan [--site NAME] [--json FILE]` | Rank known vulnerabilities by KEV, EPSS and exposure |
| `webguard health status \| watch` | Show or continuously monitor sensor health |
| `webguard events [--since 24h] [--module waf] [--verify-chain]` | Show recent events; `--verify-chain` checks for tampering |
| `webguard alert test` | Send a test alert |

**Exit codes:** 0 = success, 1 = findings at or above `--fail-on`, 2 = config or usage error.

## Deployment by hosting type

Because your sites are on mixed hosting, not every module fits every site. The scanner works everywhere because it only needs the public URL. The other three need some access to the server.

| Module | Own VPS / server | Shared hosting / cPanel | Cloud platform (Vercel, Netlify, AWS, etc.) |
| --- | --- | --- | --- |
| Site scanner | Yes, port checks on | Yes, port checks off | Yes, port checks off |
| WAF proxy | Yes, behind Nginx | No (cannot run a service) | Only on a VM/container you run; otherwise use the platform's WAF |
| Log analyzer | Yes, live with `follow --apply` | Download logs (cPanel Raw Access) and run `logs scan`; ban via `.htaccess` | Export logs (CloudWatch, Vercel log drains) as JSON and run `logs scan` |
| Integrity watcher | Yes, `watch` as a service | Via cron job if SSH/cron is allowed; else sync files down and check locally | Usually not needed: deploys are immutable builds |

Run the scanner, alerting and offline log analysis from one central machine, such as a small VPS. Run the WAF and live modules on each server you own.

### Own server: Nginx in front of the WAF

Nginx keeps handling TLS and static files and passes dynamic requests to WebGuard, which forwards them to your app:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;          # WebGuard WAF
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Set `waf.upstream` to your app (for example `http://127.0.0.1:8000`) and `trust_forwarded_for: true`, because Nginx is the only client of the WAF. Bind the WAF to `127.0.0.1` so it cannot be reached directly.

### systemd services

```ini
# /etc/systemd/system/webguard-waf.service
[Unit]
Description=WebGuard WAF
After=network.target

[Service]
User=webguard
ExecStart=/opt/webguard/.venv/bin/webguard -c /etc/webguard/webguard.yaml waf
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/webguard

[Install]
WantedBy=multi-user.target
```

Create `webguard-logs.service` (`logs follow --apply`) and `webguard-integrity.service` (`integrity watch`) the same way. The log service needs permission to run `ufw`. Grant only that through a sudoers rule rather than running as root, and prefix `ban_command` with `sudo`.

### cron schedule (central machine or shared hosting)

```cron
0 * * * *    webguard -c /etc/webguard/webguard.yaml scan
*/15 * * * * webguard -c /etc/webguard/webguard.yaml integrity check
30 2 * * *   webguard -c /etc/webguard/webguard.yaml logs scan /path/to/downloaded/access.log
```

### Shared hosting bans via .htaccess

Where you cannot run firewall commands, set `ban_command` to the included helper that adds a `Require not ip` line to the site's `.htaccess`:

```yaml
ban_command: "python3 -m webguard.helpers.htaccess_ban add {ip} /home/user/public_html/.htaccess"
unban_command: "python3 -m webguard.helpers.htaccess_ban remove {ip} /home/user/public_html/.htaccess"
```

## Security and operational notes

- **Start in monitor mode.** Run the WAF with `mode: monitor` for at least a week, review `webguard events --module waf`, and add false positives to `disabled_rules` or `allowlist` before switching to `block`.
- **Never lock yourself out.** Put your own office or VPN IP in `waf.allowlist`, and keep SSH access through a second route before enabling auto-ban.
- **Least privilege.** Run as a dedicated `webguard` user. Only the ban command needs elevated rights, granted through one sudoers line.
- **Protect secrets.** Keep SMTP passwords and webhook URLs in environment variables, and set the config file to mode `600`.
- **Scan only what you own.** Port and exposed-file checks look like reconnaissance to other people's systems. List only your own domains and servers.
- **Layered defence.** WebGuard adds to patching, strong passwords, 2FA, backups and a CDN/WAF where available. It does not replace them.
- **Backups.** Copy `/var/lib/webguard/webguard.db` with your normal backups; it holds the integrity baseline and ban history.

**Added from the research**

- **Assume speed.** Access can be handed off within seconds of a break-in, so clear-cut attacks are blocked and banned automatically. Humans review afterwards.
- **Lock the origin.** Make each origin server accept traffic only from your WAF or CDN (firewall allow-list or mTLS), or attackers simply go around it. The scanner's ORIGIN-1 check confirms this.
- **Passkeys for admins.** Use FIDO2/WebAuthn passkeys or hardware keys for every admin and hosting-panel login. They are bound to the real domain, so phishing proxies that relay SMS or app codes fail. Keep account recovery safe too, with no SMS fallback.
- **Keep history long and safe.** Retain events for at least 400 days, hash-chain them, and copy them to another machine. Espionage-style intrusions can stay hidden for months.
- **Watch the watchers.** Run the health monitor on a separate machine so disabling one server cannot silence the alarm.
- **Cloud VMs.** Require IMDSv2 with a hop limit of 1 so an SSRF bug cannot steal cloud credentials.
- **Backups you can restore.** Keep offline, immutable backups and test a restore regularly. Ransomware deletes reachable backups first.

**Known limitations**

- Regex rules can be bypassed by novel encodings and miss logic flaws, broken access control and zero-days.
- One WAF process handles roughly a few thousand requests per second on one core. Very high-traffic sites should run several instances or rely on a CDN WAF.
- Port checks use plain TCP connects. They show whether a port is open, not which software version runs there.

## Testing strategy

Tests use `pytest` and `pytest-asyncio`, run with `pytest -q`, and need no network access.

| Area | Test file | What is tested |
| --- | --- | --- |
| Attack rules | `tests/test_rules.py` | Each rule fires on known attack strings and stays quiet on a set of normal requests (search queries, JSON bodies, apostrophes in names) |
| WAF engine | `tests/test_waf_engine.py` | Allowlist, blocklist, rate limiting with a fake clock, ban after N violations, monitor vs block |
| WAF proxy | `tests/test_waf_proxy.py` | End-to-end with a local `aiohttp` test upstream: clean requests pass, attacks get 403, headers are forwarded |
| API guard | `tests/test_apiguard.py` | CL+TE and duplicate-header requests rejected; JWTs with `alg: none`, HS256 swap, `jku`/`jwk` headers flagged; unknown JSON fields rejected by schema; ID-enumeration and session-anomaly thresholds |
| Scanner | `tests/test_scanner.py` | Local test server with missing headers, weak and strict CSPs, repeated nonces, soft-404 pages, a fake `.env`, and `security.txt` variants |
| Log analyzer | `tests/test_logwatch.py` | Parsing all three formats, malformed lines, each threshold, ban command built safely from hostile input |
| Integrity | `tests/test_integrity.py` | Added, modified, removed and permission changes in a temp folder; web-shell pattern detection |
| Deception | `tests/test_deception.py` | Decoy hit raises the right severity; canary credentials trigger a ban |
| Prioritizer | `tests/test_vulnprio.py` | Recorded OSV, KEV and EPSS feed samples produce the expected P1–P4 ranking |
| Health | `tests/test_health.py` | Missed heartbeat, stalled log, broken hash chain each raise an alert |

The false-positive suite matters as much as the attack suite. Add every false positive you meet in monitor mode as a test case. Before each release, also run the WAF against the OWASP Juice Shop test app to confirm common attacks are blocked.

## Roadmap

| Phase | Version | Adds |
| --- | --- | --- |
| 1. Close the most-used doors (weeks 1–6) | 0.1 | Site scanner incl. strict CSP, origin exposure, remote-access ports and `security.txt`; alerts; config; CLI |
|  | 0.2 | Log analyzer with dry-run and `--apply` bans; vulnerability prioritizer (KEV + EPSS) |
| 2. Harden the access paths (months 2–4) | 0.3 | File integrity watcher; hash-chained event store with off-host copy |
|  | 0.4 | WAF proxy in monitor mode with API and protocol guard |
| 3. See and trap what gets past (months 4–12) | 0.5 | Deception module; health monitor |
|  | 1.0 | WAF block mode, systemd units, Docker image, full test suite |
| Later |  | Web dashboard; MITRE ATT&CK and D3FEND tags on every rule and alert; GeoIP blocking; OWASP Core Rule Set import; shared ban list across servers |

The phases follow your research's implementation blueprint, scaled down to websites. First close the paths attackers use most (exposed software and weak spots on the edge), then harden access, then add deep visibility and traps. Each release protects you on its own, and the riskiest part, blocking live traffic, comes last.

Outside WebGuard, run these alongside the same phases: passkeys for all admins (phase 1), SAST, secret scanning and SCA in your CI pipeline (phase 2), and regular restore drills and penetration tests (phase 3).

## Sources

The figures in the threat model and defence layers come from the research "Reversing the Adversary Playbook: Offensive Tradecraft and Defensive System Architecture". They have not been checked again against the original reports. Before quoting any figure elsewhere, confirm it in the original report.

**Cited in that research**

- Verizon, 2026 Data Breach Investigations Report (verizon.com)
- Google/Mandiant, M-Trends 2026, as reported by Help Net Security, Cybersecurity Asia and Lyrie
- Axonius, "Verizon DBIR 2026: Back to the Fundamentals, Beyond CVEs"
- Kiteworks, "Vulnerability Exploitation Tops 2026 DBIR Initial Access"
- Sophos, Cymulate and Ciberia Labs on MITRE ATT&CK v19 and the new Defense Impairment tactic
- Unified Kill Chain (unifiedkillchain.com), Kraven Security and Cyberengage on the Unified Kill Chain
- BSG, "Cyber Kill Chain vs MITRE ATT&CK: A Defender's Guide"
- Red River, "NIST Zero Trust Architecture: SP 800-207 Explained"
- Adaptive Security, "Phishing-Resistant MFA: Why FIDO2 and Passkeys Prevent AiTM"
- Levo.ai, "RASP vs WAF for API Security Guide (2026)"
- DeceptIQ, "Cyber Deception"
- Picus Security, "AI-Enabled Cyber Attacks: What They Are and How to Defend"
- Safeguard.sh, "NIST Secure Coding Standards Explained"

**Standards and data feeds WebGuard uses**

- [OWASP Top 10](https://owasp.org/Top10/) and [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [MITRE ATT&CK](https://attack.mitre.org/) and [MITRE D3FEND](https://d3fend.mitre.org/)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
- [OSV.dev](https://osv.dev/)
- [RFC 8725: JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 9116: security.txt](https://www.rfc-editor.org/rfc/rfc9116)

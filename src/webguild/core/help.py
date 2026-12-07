"""Step-by-step fix guides for every check, by hosting platform.

The catalog (catalog.py) has the one-line title, why and fix shown next to a finding.
This adds the longer guide behind the "Step-by-step guide" link: exact settings and code
for the platforms our customers use most.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from webguild.core.catalog import CATALOG, Issue


@dataclass(frozen=True)
class Step:
    platform: str
    text: str
    code: str = ""


@dataclass(frozen=True)
class Guide:
    group: str
    more: str = ""                       # a longer explanation, if useful
    steps: list[Step] = field(default_factory=list)
    check_after: str = "Press “Scan now” on the site's page to confirm the fix."


GROUPS = ["Availability", "HTTPS and certificates", "Security headers", "Cookies",
          "Exposed files", "Email protection", "Supabase", "Domain", "Network"]


def header_steps(*headers: tuple[str, str]) -> list[Step]:
    """How to add response headers on each platform."""
    vercel = ",\n".join(f'        {{ "key": "{k}", "value": "{v}" }}' for k, v in headers)
    netlify = "\n".join(f"  {k}: {v}" for k, v in headers)
    nginx = "\n".join(f'add_header {k} "{v}" always;' for k, v in headers)
    apache = "\n".join(f'  Header always set {k} "{v}"' for k, v in headers)
    names = ", ".join(k for k, _ in headers)
    return [
        Step("Vercel", "In vercel.json at the root of the project, then redeploy:",
             '{\n  "headers": [\n    {\n      "source": "/(.*)",\n      "headers": [\n'
             f"{vercel}\n      ]\n    }}\n  ]\n}}"),
        Step("Netlify", "In a file called _headers in the folder you publish:", f"/*\n{netlify}"),
        Step("Cloudflare", f"Rules → Transform Rules → Modify Response Header → Create rule. "
             f"Apply to all incoming requests and choose “Set static” for: {names}."),
        Step("Nginx", "Inside the server { } block for the site, then run "
             "`sudo nginx -t && sudo systemctl reload nginx`:", nginx),
        Step("Apache / cPanel", "In the .htaccess file in the site's main folder "
             "(cPanel: File Manager → public_html → .htaccess):",
             f"<IfModule mod_headers.c>\n{apache}\n</IfModule>"),
        Step("WordPress", "Most hosts: add the Apache lines above to .htaccess. Or use a "
             "plugin such as “Headers Security Advanced & HSTS WP” and turn on the "
             f"setting for {names}."),
    ]


GUIDES: dict[str, Guide] = {
    # ---------------------------------------------------------------------- availability
    "UP-1": Guide("Availability", steps=[
        Step("Any server", "Check the site from another network (for example your phone's "
             "mobile data). If it works there, a firewall may be blocking our scanner."),
        Step("Any server", "Look at the web server's error log for the time of the alert: "
             "Nginx `/var/log/nginx/error.log`, Apache `/var/log/apache2/error.log`, cPanel "
             "“Errors”, Vercel/Netlify the deployment's function logs."),
        Step("Cloudflare", "If Cloudflare shows a challenge page to our scanner, add a WAF "
             "rule that skips challenges for the user agent containing “WebGuildScanner”."),
    ], check_after="We check uptime every few minutes and email you when it's back."),
    "UP-2": Guide("Availability", steps=[
        Step("Any site", "Turn on page caching (WordPress: a caching plugin such as WP Super "
             "Cache; Next.js: static or cached pages), and serve images in modern formats."),
        Step("Any site", "Put the site behind a CDN such as Cloudflare (the free plan is enough "
             "for most sites)."),
        Step("Your own server", "Look for slow database queries and check CPU and memory: an "
             "overloaded server is the most common cause."),
    ]),
    # ---------------------------------------------------------------------- https
    "TLS-1": Guide("HTTPS and certificates", more="If the site starts on https:// but then "
                   "redirects to http://, the redirect is the problem: often a custom domain "
                   "that isn't set up for HTTPS at the host.", steps=[
        Step("Vercel / Netlify / GitHub Pages", "Certificates are free and automatic. In the "
             "project's Domains settings make sure the custom domain shows a valid certificate; "
             "on GitHub Pages tick “Enforce HTTPS” under Settings → Pages."),
        Step("cPanel", "SSL/TLS Status → Run AutoSSL. Then turn on “Force HTTPS Redirect” "
             "under Domains."),
        Step("Your own server (Nginx/Apache)", "Install a free Let's Encrypt certificate:",
             "sudo apt install certbot python3-certbot-nginx   # or python3-certbot-apache\n"
             "sudo certbot --nginx -d example.com -d www.example.com"),
        Step("Cloudflare", "SSL/TLS → Overview: choose “Full (strict)”, and under Edge "
             "Certificates turn on “Always Use HTTPS”."),
    ]),
    "TLS-2": Guide("HTTPS and certificates", steps=[
        Step("Nginx", "Add a server block that sends all http:// traffic to https://:",
             "server {\n    listen 80;\n    server_name example.com www.example.com;\n"
             "    return 301 https://$host$request_uri;\n}"),
        Step("Apache / cPanel", "In .htaccess:",
             "RewriteEngine On\nRewriteCond %{HTTPS} off\n"
             "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]"),
        Step("Cloudflare", "SSL/TLS → Edge Certificates → turn on “Always Use HTTPS”."),
        Step("Vercel / Netlify", "Done automatically for every domain on the project."),
    ]),
    "TLS-3": Guide("HTTPS and certificates", steps=[
        Step("Any host", "Make sure the certificate covers the exact name visitors use "
             "(both example.com and www.example.com), and that it hasn't expired."),
        Step("Your own server", "Install the full chain, not just the site certificate. With "
             "Let's Encrypt in Nginx use `fullchain.pem`, not `cert.pem`:",
             "ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\n"
             "ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;"),
        Step("cPanel", "SSL/TLS Status → Run AutoSSL, or reinstall the certificate under "
             "SSL/TLS → Manage SSL sites."),
    ]),
    "TLS-4": Guide("HTTPS and certificates", steps=[
        Step("Let's Encrypt (certbot)", "Renew now and check automatic renewal works:",
             "sudo certbot renew\nsudo certbot renew --dry-run\n"
             "systemctl list-timers | grep certbot"),
        Step("cPanel", "SSL/TLS Status → Run AutoSSL, and make sure AutoSSL is enabled for the "
             "domain."),
        Step("Bought certificate", "Renew with the seller, then install the new certificate "
             "and its chain on the server or host."),
    ]),
    "TLS-5": Guide("HTTPS and certificates", steps=[
        Step("Nginx", "Allow TLS 1.3 (needs OpenSSL 1.1.1 or newer):",
             "ssl_protocols TLSv1.2 TLSv1.3;"),
        Step("Apache", "In the SSL settings:", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
        Step("Cloudflare", "SSL/TLS → Edge Certificates → turn on TLS 1.3."),
    ]),
    "PQ-1": Guide("HTTPS and certificates", more="Post-quantum key exchange "
                  "(X25519MLKEM768) protects today's traffic against future quantum computers. "
                  "Browsers already support it; the server needs OpenSSL 3.5 or newer.", steps=[
        Step("Cloudflare / Vercel / big hosts", "Usually already on. If our check still "
             "reports it, the connection is answered by your own server behind them."),
        Step("Your own server", "Upgrade to an OS with OpenSSL 3.5+ (Ubuntu 26.04, Debian 13, "
             "RHEL 10.1+), and remove any fixed curve list from the server settings:",
             "# remove lines like this one:\nssl_ecdh_curve X25519:prime256v1;"),
    ]),
    # ---------------------------------------------------------------------- headers
    "HDR-1": Guide("Security headers", more="Only add includeSubDomains if every subdomain "
                   "works on HTTPS. Start with a short max-age (for example 300) and raise it "
                   "once you're sure.",
                   steps=header_steps(("Strict-Transport-Security",
                                       "max-age=31536000; includeSubDomains"))),
    "HDR-2": Guide("Security headers", more="A policy that is too strict can break your "
                   "site, so start in report-only mode: browsers report what would be blocked "
                   "(see the browser console) without blocking it. Adjust, then rename the "
                   "header to Content-Security-Policy.",
                   steps=header_steps((
                       "Content-Security-Policy-Report-Only",
                       "default-src 'self'; img-src 'self' data: https:; "
                       "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"))),
    "CSP-1": Guide("Security headers", more="The strongest policy gives each page load a "
                   "random nonce and only runs scripts that carry it. Lists of allowed domains "
                   "and 'unsafe-inline' are easy to get around.", steps=[
        Step("The policy", "Generate a new random nonce for every response, add it to each "
             "<script nonce=\"...\"> tag, and send:",
             "Content-Security-Policy: script-src 'nonce-RANDOM' 'strict-dynamic'; "
             "object-src 'none'; base-uri 'none'"),
        Step("Next.js", "Follow the Next.js guide “Content Security Policy” (search "
             "nextjs.org/docs for it): a middleware creates the nonce and Next.js adds it to "
             "its own scripts."),
        Step("Static sites", "Without a server to create nonces, use hashes of your inline "
             "scripts (`'sha256-...'`) instead; the browser console shows the hash to use."),
    ]),
    "CSP-2": Guide("Security headers", more="Trusted Types make the browser refuse "
                   "dangerous assignments like element.innerHTML = untrustedText. Test with "
                   "report-only first: some libraries need updates.", steps=[
        Step("Any platform", "Add this to the end of your existing policy:",
             "require-trusted-types-for 'script'"),
    ]),
    "HDR-3": Guide("Security headers",
                   steps=header_steps(("X-Content-Type-Options", "nosniff"))),
    "HDR-4": Guide("Security headers", more="frame-ancestors in the CSP is the modern way; "
                   "X-Frame-Options is for old browsers. Use 'none' if no site, including "
                   "yours, ever needs to show your pages in a frame.",
                   steps=header_steps(("Content-Security-Policy", "frame-ancestors 'self'"),
                                      ("X-Frame-Options", "SAMEORIGIN"))),
    "HDR-5": Guide("Security headers",
                   steps=header_steps(
                       ("Referrer-Policy", "strict-origin-when-cross-origin"),
                       ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"))),
    "HDR-6": Guide("Security headers", steps=[
        Step("Nginx", "In the http { } block:", "server_tokens off;"),
        Step("Apache", "In the main configuration (not .htaccess):",
             "ServerTokens Prod\nServerSignature Off"),
        Step("PHP", "In php.ini (cPanel: MultiPHP INI Editor):", "expose_php = Off"),
        Step("Express (Node.js)", "In your app:", "app.disable('x-powered-by');"),
        Step("Next.js", "In next.config.js:", "module.exports = { poweredByHeader: false };"),
    ]),
    # ---------------------------------------------------------------------- cookies
    "CK-1": Guide("Cookies", more="Secure: only sent over HTTPS. HttpOnly: page scripts "
                  "can't read it, so injected scripts can't steal the login. SameSite=Lax: "
                  "not sent with most requests from other sites.", steps=[
        Step("PHP", "In php.ini, or before session_start():",
             "session.cookie_secure = 1\nsession.cookie_httponly = 1\n"
             "session.cookie_samesite = \"Lax\""),
        Step("WordPress", "WordPress sets its own login cookies correctly over HTTPS. If a "
             "plugin's cookie is flagged, update the plugin or ask its author."),
        Step("Express (Node.js)", "When setting the cookie:",
             "res.cookie('session', value, { secure: true, httpOnly: true, sameSite: 'lax' });"),
        Step("Django", "In settings.py:",
             "SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\n"
             "SESSION_COOKIE_SAMESITE = 'Lax'"),
    ]),
    # ---------------------------------------------------------------------- exposure
    "EXP-1": Guide("Exposed files", more="Treat every password and key in the file as "
                   "stolen: bots look for these files all day. Blocking the file is not "
                   "enough on its own.", steps=[
        Step("First", "Change every password, API key and secret the file contained "
             "(database, email, payment, cloud keys)."),
        Step("Nginx", "Block hidden files and backups:",
             "location ~ /\\.(?!well-known) { deny all; }\n"
             "location ~* \\.(sql|bak|zip|tar|gz|old|env)$ { deny all; }"),
        Step("Apache / cPanel", "In .htaccess:",
             "RedirectMatch 404 /\\.(?!well-known)\n"
             "<FilesMatch \"\\.(sql|bak|zip|tar|gz|old|env)$\">\n  Require all denied\n"
             "</FilesMatch>"),
        Step("Better", "Keep .env, .git and backups outside the public web folder "
             "altogether, and deploy without the .git folder."),
    ]),
    "SEC-1": Guide("Exposed files", steps=[
        Step("Any site", "Create the file /.well-known/security.txt (Vercel and Next.js: "
             "public/.well-known/security.txt; cPanel: public_html/.well-known/). Renew the "
             "Expires date every year:",
             "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\n"
             "Preferred-Languages: en"),
    ]),
    # ---------------------------------------------------------------------- email / dns
    "DNS-1": Guide("Email protection", more="SPF lists the services allowed to send email "
                   "for your domain. There must be only one SPF record.", steps=[
        Step("Google Workspace", "TXT record at the domain itself (host @):",
             "v=spf1 include:_spf.google.com ~all"),
        Step("Microsoft 365", "TXT record at the domain itself (host @):",
             "v=spf1 include:spf.protection.outlook.com -all"),
        Step("Domain that never sends email", "Say so, so nobody can fake it:",
             "v=spf1 -all"),
        Step("Several services", "Combine them in one record, for example Google plus a "
             "newsletter tool:", "v=spf1 include:_spf.google.com include:sendgrid.net ~all"),
    ]),
    "DNS-2": Guide("Email protection", more="DMARC tells receivers what to do with email that "
                   "fails SPF/DKIM checks, and sends you reports. Start with p=none, read the "
                   "reports for 2 to 4 weeks, then tighten.", steps=[
        Step("Step 1: monitor", "TXT record with host _dmarc:",
             "v=DMARC1; p=none; rua=mailto:dmarc@example.com"),
        Step("Step 2: enforce", "When the reports only show your real services, change it to:",
             "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"),
        Step("Domain that never sends email", "Go straight to the strictest policy:",
             "v=DMARC1; p=reject;"),
        Step("Where to add it", "In your DNS provider (Namecheap: Advanced DNS; Cloudflare: "
             "DNS → Records; GoDaddy: DNS Management) add a TXT record. Host/Name: _dmarc."),
    ]),
    # ---------------------------------------------------------------------- supabase
    "SUPA-1": Guide("Supabase", more="The anon key in your website is public by design; "
                    "Row Level Security (RLS) is what protects the data.", steps=[
        Step("Supabase SQL editor", "Turn on RLS, then allow each user to read only their "
             "own rows (adjust the column name):",
             "alter table public.profiles enable row level security;\n\n"
             "create policy \"Users read their own rows\"\n  on public.profiles for select\n"
             "  using (auth.uid() = user_id);"),
        Step("Check", "Supabase dashboard → Advisors → Security Advisor lists every table "
             "without RLS."),
    ]),
    "SUPA-2": Guide("Supabase", more="The service_role key ignores every security rule. "
                    "Assume it has been copied.", steps=[
        Step("Now", "Supabase dashboard → Project Settings → API keys: rotate (roll) the "
             "service_role / secret key."),
        Step("Then", "Remove the key from all front-end code and environment variables that "
             "start with NEXT_PUBLIC_ or VITE_. Use it only in server code."),
        Step("Check", "Look at the database logs for activity you don't recognise."),
    ]),
    # ---------------------------------------------------------------------- domain
    "INT-1": Guide("Domain", steps=[
        Step("At your registrar", "Log in where you bought the domain (Namecheap, GoDaddy, "
             "Cloudflare, your local registrar...) and renew it for at least a year."),
        Step("Auto-renew", "Turn on automatic renewal and check the payment card's expiry "
             "date. Make sure the registrar's emails reach someone who reads them."),
    ]),
    "INT-2": Guide("Domain", steps=[
        Step("At your registrar", "Domain settings → turn on 'Transfer lock' or "
             "'Registrar lock'. It is free."),
        Step("Also", "Turn on two-factor login for the registrar account."),
    ]),
    "INT-3": Guide("Domain", more="Google only lists sites it has seen serving harmful "
                   "content, so assume the site was hacked.", steps=[
        Step("Find out what", "Google Search Console → Security & manual actions → Security "
             "issues shows example pages."),
        Step("Clean up", "Restore clean files from a backup or remove the injected code, update "
             "the CMS and plugins, change every password (hosting, CMS, database, FTP)."),
        Step("Ask for review", "In Search Console press 'Request review'. It usually takes "
             "1 to 3 days."),
    ]),
    "INT-4": Guide("Domain", more="We compare the nameservers (NS) and mail servers (MX) "
                   "with the ones we saw before.", check_after="If you made the change, press "
                   "“These changes are mine” on the site's page.", steps=[
        Step("If it was you", "Moved DNS to Cloudflare or changed email provider? Mark the "
             "change as expected on the site's page."),
        Step("If it wasn't", "Log in to your registrar and DNS provider, change the passwords, "
             "turn on two-factor login, put the old records back and contact their support."),
    ]),
    "INT-5": Guide("Domain", more="We try about 200 look-alikes of your domain (dnstwist "
                   "style) and report the ones registered. We only look them up in public "
                   "DNS; we never visit them.", check_after="Press “We know these” on the "
                   "site's page: after that, only newly registered ones are reported.", steps=[
        Step("Check who owns it", "Look the domain up at lookup.icann.org. Yours or a "
             "partner's? Then it's fine."),
        Step("If it imitates you", "Report it to the registrar's abuse address (in the "
             "lookup) and at safebrowsing.google.com/safebrowsing/report_phish."),
        Step("Protect your name", "Set DMARC to p=reject (check DNS-2) and register the "
             "most convincing look-alikes yourself."),
    ]),
    "INT-6": Guide("Domain", more="We find your subdomains in public certificate logs and "
                   "look up where they point. For verified sites we also load each one once "
                   "to spot a service's “no such site” page.", steps=[
        Step("Find the record", "In your DNS provider, find the CNAME record for the "
             "subdomain named in the finding."),
        Step("Not used any more?", "Delete the record. This is the fix in most cases."),
        Step("Still needed?", "Create the app, site or bucket again under your own account "
             "with the same name, then add the domain to it."),
        Step("If it was already taken", "Delete the record now, then check what was served "
             "there and tell affected users."),
    ]),
    "NET-1": Guide("Network", more="We try to connect to these ports on the addresses your "
                   "site points to; we never try to log in.", steps=[
        Step("Close the port", "In your firewall or hosting control panel (security group, "
             "ufw, Windows Firewall), remove the rule that allows the port from anywhere."),
        Step("Use a VPN", "Reach the server over WireGuard or Tailscale, or use your host's "
             "web console."),
        Step("Check for a break-in", "If it was open for a while, look for new user accounts "
             "and unknown programs, and change the passwords."),
    ]),
    "NET-2": Guide("Network", more="Connecting is all we do; we never send a query.", steps=[
        Step("Listen locally", "MySQL: bind-address = 127.0.0.1. PostgreSQL: listen_addresses "
             "= 'localhost'. Redis: bind 127.0.0.1 and protected-mode yes. MongoDB: "
             "net.bindIp: 127.0.0.1."),
        Step("Firewall", "Block the port from the internet, even when the database has a "
             "password."),
        Step("Check the data", "Look for unknown databases or a ransom note table, and "
             "change the database passwords."),
    ]),
    "NET-3": Guide("Network", steps=[
        Step("Close it now", "Block the port in the firewall. For Docker, remove "
             "-H tcp://0.0.0.0:2375 from the daemon settings."),
        Step("Check the server", "Look for containers, pods or programs you didn't start "
             "(crypto miners are common), and rebuild the server if you find any."),
    ]),
    "NET-4": Guide("Network", steps=[
        Step("Switch to SFTP", "Most hosts and FTP programs (FileZilla, WinSCP) support SFTP "
             "with the same login."),
        Step("Turn FTP off", "Stop and disable the FTP service (vsftpd, ProFTPD, FileZilla "
             "Server), then close port 21."),
    ]),
    "NET-5": Guide("Network", steps=[
        Step("Keys only", "Add your SSH key, then set PasswordAuthentication no and "
             "PermitRootLogin no, and restart SSH."),
        Step("Optional", "Allow SSH only from your own addresses, or put it behind a VPN."),
    ]),

}


def guide(check_id: str) -> tuple[Issue, Guide] | None:
    if check_id not in CATALOG:
        return None
    return CATALOG[check_id], GUIDES.get(check_id, Guide("Other"))


def by_group() -> list[tuple[str, list[tuple[str, Issue]]]]:
    out = []
    for group in GROUPS:
        items = [(cid, CATALOG[cid]) for cid, g in GUIDES.items() if g.group == group]
        if items:
            out.append((group, items))
    return out

"""Plain-language text for every finding, in one place.

Checks only say *what they saw* (the detail). The title, why-it-matters and how-to-fix
text lives here, so wording stays consistent and can later be translated.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Issue:
    title: str
    why: str
    fix: str


CATALOG: dict[str, Issue] = {
    # --- Availability -------------------------------------------------------------
    "UP-1": Issue(
        "Site is down or returning errors",
        "Visitors cannot use the site, and search engines may lower its ranking.",
        "Check that the web server and app are running and look at the server error log. "
        "If a firewall or Cloudflare blocks our scanner, allow the WebGuild scanner.",
    ),
    "UP-2": Issue(
        "Site is slow to respond",
        "Slow pages lose visitors and rank lower in search results.",
        "Turn on caching, use a CDN, and check for slow database queries or an overloaded server.",
    ),
    # --- HTTPS / TLS -------------------------------------------------------------------
    "TLS-1": Issue(
        "Site does not use HTTPS",
        "Without HTTPS anyone on the network can read or change what visitors send and see, "
        "including passwords. Browsers mark the site 'Not secure'.",
        "Get a free certificate (Let's Encrypt, or your host's SSL option) and serve the site on "
        "https://.",
    ),
    "TLS-2": Issue(
        "HTTP version does not redirect to HTTPS",
        "Visitors who type the address without https:// get an unprotected version of the site.",
        "Add a permanent (301) redirect from http:// to https:// in your server or host settings.",
    ),
    "TLS-3": Issue(
        "SSL certificate is not valid",
        "Browsers show a full-page security warning and most visitors will leave.",
        "Renew or reissue the certificate for the correct domain name and install the full chain.",
    ),
    "TLS-4": Issue(
        "SSL certificate expires soon",
        "When it expires, browsers block the site with a security warning.",
        "Renew the certificate now, and turn on automatic renewal (for example certbot or your "
        "host's auto-SSL).",
    ),
    "TLS-5": Issue(
        "TLS 1.3 is not supported",
        "TLS 1.3 is faster and safer, and is required for post-quantum protection.",
        "Update the web server and OpenSSL, and enable TLS 1.3 in the server's SSL settings.",
    ),
    "PQ-1": Issue(
        "No post-quantum protection on connections",
        "Traffic recorded today could be decrypted by future quantum computers "
        "('harvest now, decrypt later').",
        "Run the web server on OpenSSL 3.5 or newer (Ubuntu 26.04, Debian 13, RHEL 10.1+) "
        "and remove any fixed curve list such as `ssl_ecdh_curve X25519:prime256v1;`.",
    ),
    # --- Security headers --------------------------------------------------------------
    "HDR-1": Issue(
        "HTTPS is not enforced (HSTS)",
        "Without HSTS, an attacker on public Wi-Fi can push visitors back to an unencrypted "
        "version.",
        "Add the header `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    ),
    "HDR-2": Issue(
        "No Content Security Policy",
        "A CSP limits the damage if an attacker manages to inject a script (XSS) into a page.",
        "Add a `Content-Security-Policy` header. Start in report-only mode, then enforce it.",
    ),
    "CSP-1": Issue(
        "Content Security Policy is weak",
        "This policy still lets injected scripts run, so it gives little protection against XSS.",
        "Use a nonce- or hash-based policy with `'strict-dynamic'`, and add "
        "`object-src 'none'` and `base-uri 'none'`.",
    ),
    "CSP-2": Issue(
        "Trusted Types not enabled",
        "Trusted Types block the most common way scripts are injected through page code (DOM XSS).",
        "When your scripts are ready, add `require-trusted-types-for 'script'` to the CSP.",
    ),
    "HDR-3": Issue(
        "Browser content sniffing allowed",
        "Browsers may treat an uploaded file as a script and run it.",
        "Add the header `X-Content-Type-Options: nosniff`.",
    ),
    "HDR-4": Issue(
        "Site can be framed by other sites (clickjacking)",
        "Another site can show your pages in a hidden frame and trick visitors into clicking.",
        "Add `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: SAMEORIGIN`).",
    ),
    "HDR-5": Issue(
        "Privacy headers missing",
        "Without them, page addresses leak to other sites and embedded content can use features "
        "such as the camera or location.",
        "Add `Referrer-Policy: strict-origin-when-cross-origin` and a `Permissions-Policy` header.",
    ),
    "HDR-6": Issue(
        "Server reveals its software version",
        "Attackers use version numbers to find known vulnerabilities to exploit.",
        "Hide version details (Nginx: `server_tokens off;`, PHP: `expose_php = Off`) and remove "
        "`X-Powered-By`.",
    ),
    "CK-1": Issue(
        "Cookies missing security settings",
        "Cookies without these settings can be stolen or sent along with attacks from other sites.",
        "Set cookies with `Secure`, `HttpOnly` (for login/session cookies) and `SameSite=Lax`.",
    ),
    # --- Exposure ----------------------------------------------------------------------
    "EXP-1": Issue(
        "Sensitive file is publicly readable",
        "Files like .env, .git or backups often contain passwords, API keys or the full source "
        "code. Bots search for them constantly.",
        "Delete the file from the web folder or block access to it, then change every password "
        "and key it contained, because it may already have been copied.",
    ),
    "SEC-1": Issue(
        "No valid security.txt",
        "Security researchers who find a problem have no clear way to tell you.",
        "Publish `/.well-known/security.txt` with a `Contact:` and an `Expires:` date under a year "
        "away (RFC 9116).",
    ),
    # --- Email / DNS -------------------------------------------------------------------
    "DNS-1": Issue(
        "Email sender protection (SPF) missing or weak",
        "Anyone can send email that appears to come from your domain, a common way to scam "
        "customers.",
        "Add an SPF TXT record listing your email providers, ending in `-all` or `~all` "
        "(for example `v=spf1 include:_spf.google.com ~all`).",
    ),
    "DNS-2": Issue(
        "Email spoofing protection (DMARC) missing or not enforced",
        "Without an enforced DMARC policy, receivers deliver fake emails that use your domain.",
        "Add a TXT record at `_dmarc.<your domain>`, starting with `v=DMARC1; p=none; rua=...` "
        "to collect reports, then move to `p=quarantine` or `p=reject`.",
    ),
    # --- Supabase ----------------------------------------------------------------------
    "SUPA-1": Issue(
        "Database table readable by anyone",
        "Anyone can download this table using the public key that is built into your website.",
        "Enable Row Level Security on the table (`alter table ... enable row level security;`) "
        "and add policies that allow only the right users to read it.",
    ),
    "SUPA-2": Issue(
        "Supabase secret key exposed in the website",
        "The service_role key bypasses all security rules. Anyone with it can read, change or "
        "delete your entire database.",
        "Rotate the key in the Supabase dashboard immediately, remove it from all front-end code, "
        "and use it only on a server.",
    ),
    # --- Domain and threat intelligence ---------------------------------------------
    "INT-1": Issue(
        "Domain name about to expire",
        "When a domain expires the site and email stop working, and anyone can register it, "
        "including attackers who then receive your customers' email and logins.",
        "Renew the domain at your registrar now and turn on automatic renewal with a card that "
        "won't expire.",
    ),
    "INT-2": Issue(
        "Domain transfer lock is off",
        "Without the lock, someone who gets into your registrar account or tricks its support "
        "can move the domain to another registrar and take over the site and email.",
        "Turn on 'transfer lock' (also called 'registrar lock') in your registrar's dashboard, "
        "and protect the registrar account with two-factor login.",
    ),
    "INT-3": Issue(
        "Site is on Google's malware or phishing list",
        "Chrome, Firefox and Safari block the site with a red warning page, and search results "
        "flag it. It usually means the site was hacked and is serving harmful content.",
        "Treat it as a hack: find and remove the malicious files or pages, change all passwords, "
        "update the software, then ask for a review in Google Search Console (Security issues).",
    ),
    "INT-4": Issue(
        "Nameservers or mail servers changed",
        "Changing a domain's nameservers or mail servers redirects all its traffic or email. "
        "Attackers do this after taking over a registrar or DNS account (domain hijacking).",
        "If your team made the change, mark it as expected. If not, log in to your registrar "
        "and DNS provider now, change their passwords, turn on two-factor login and put the "
        "records back.",
    ),
    "INT-5": Issue(
        "Look-alike domains registered",
        "Someone owns domains that look like yours (a letter changed, 'login' added, another "
        "ending). They are used for phishing emails and fake login pages that your customers "
        "and staff can't tell apart from yours, and those that receive email can catch "
        "messages sent to a mistyped address.",
        "Open each one. If it's yours, keep it and point it at your site. If it imitates you, "
        "report it to the registrar's abuse contact and to Google Safe Browsing, warn your "
        "staff and customers, and set DMARC to reject so it can't send as your domain.",
    ),
    "INT-6": Issue(
        "Subdomain can be taken over",
        "The subdomain still points at a hosting service or a name that no longer exists. "
        "Whoever claims it there controls pages on your own domain: they can host phishing "
        "that passes every check, read cookies set for your domain, and get certificates "
        "for it.",
        "Delete the DNS record if you don't use the subdomain any more. If you do, set the "
        "service up again (the GitHub Pages site, Heroku app, bucket, ...) under your "
        "account before someone else does.",
    ),
    # --- Network exposure (deep check: verified sites only) ------------------------------
    "NET-1": Issue(
        "Remote access open to the internet",
        "Remote Desktop, VNC, Telnet and Windows file sharing reachable from anywhere are the "
        "most common way ransomware gangs get in: bots try stolen and guessed passwords on "
        "them all day, and old versions have holes that need no password at all.",
        "Close the port in your firewall or hosting control panel. Reach the server through a "
        "VPN (WireGuard, Tailscale) or your provider's console instead, and use two-factor "
        "login.",
    ),
    "NET-2": Issue(
        "Database open to the internet",
        "Anyone can try to log in to the database, and many (Redis, MongoDB, Elasticsearch, "
        "Memcached) answer without a password by default. Exposed databases are found by bots "
        "within hours, copied, wiped and held for ransom.",
        "Make the database listen only on 127.0.0.1 or your private network, and block the "
        "port in the firewall. Apps on the same server don't need it open to the world.",
    ),
    "NET-3": Issue(
        "Server control API open to the internet",
        "The Docker, Kubernetes and etcd control ports give whoever reaches them control of "
        "the server or cluster: an open Docker port (2375) means anyone can run programs on it "
        "as the administrator.",
        "Close the port in the firewall now. If you need remote control, use the TLS-protected "
        "ports with client certificates, reached over a VPN.",
    ),
    "NET-4": Issue(
        "Unencrypted file transfer (FTP) open",
        "FTP sends passwords and files as plain text, so anyone on the path can read them, "
        "and FTP logins are guessed by bots constantly.",
        "Use SFTP (over SSH) instead and turn the FTP server off.",
    ),
    "NET-5": Issue(
        "SSH open to the internet",
        "SSH is normal on servers, but bots try passwords on it all day. It is safe with key "
        "logins only; with passwords allowed, one weak password is enough.",
        "Turn off password logins (PasswordAuthentication no) and root login "
        "(PermitRootLogin no) in /etc/ssh/sshd_config, or limit SSH to your own addresses.",
    ),
}


def issue(check_id: str) -> Issue:
    try:
        return CATALOG[check_id]
    except KeyError:
        raise KeyError(f"no catalog entry for check {check_id!r}") from None

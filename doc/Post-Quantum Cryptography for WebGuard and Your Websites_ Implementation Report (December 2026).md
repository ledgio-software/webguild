# Post-Quantum Cryptography for WebGuard and Your Websites: Implementation Report (December 2026)

Turn on hybrid post-quantum key exchange (X25519MLKEM768) now, wherever you terminate TLS: Nginx, CDNs, load balancers, and WebGuard's own outbound clients. It is standardized (RFC 10024, August 2026), on by default in every major browser, and needs nothing more than OpenSSL 3.5+ plus a config that does not switch it off.\[1\] Do not deploy post-quantum certificates or signatures on the public web yet. Browsers will not accept them in X.509 form, and the industry is moving to Merkle Tree Certificates, with a 2027 target.\[2\] For WebGuard, the most useful additions are a PQ-readiness scanner check, a hybrid-PQ TLS posture for its own connections, and a crypto inventory (CBOM) feature. Symmetric primitives like SHA-256, HMAC and AES-256 can stay as they are.

## TL;DR

- **Do now: key exchange.** Upgrade servers to an OS that ships OpenSSL 3.5+ (Ubuntu 26.04, Debian 13, RHEL 10.1+). Remove any pinned `ssl_ecdh_curve` list that leaves out X25519MLKEM768, then verify with `openssl s_client -groups X25519MLKEM768`. Most visitors are already PQ-capable: Cloudflare said in June 2026 that "over two-thirds of browser traffic" to its network is protected with post-quantum encryption. Most origins are not: only 18.3% of origins support it, according to TechnologyChecker.io's analysis of Cloudflare Radar data for October 2026.
- **The standards are settled for key exchange, still moving for signatures.**
  - Final: FIPS 203/204/205 (August 2024), RFC 10024 (August 2026), and the final NIST IR 8547 (27 October 2026), which deprecates RSA/ECC after 2030 and disallows them after 2035.
  - Not yet final: FN-DSA (FIPS 206), HQC (expected FIPS 207), PQ certificates for the Web PKI, and PQ JWE.
- **WebGuard work, in priority order:**
  1. Add scanner checks for the negotiated TLS group, SSH KEX and a pinned-group misconfiguration.
  2. Use Python 3.15+ with OpenSSL 3.5 so outbound connections (webhooks, SMTP, syslog, feeds) negotiate and log X25519MLKEM768.
  3. Add a CycloneDX CBOM and crypto-agility config.
  4. Postpone PQ JWT, PQ certificates and liboqs-based code paths.

## Key Findings

1. **Harvest-now-decrypt-later (HNDL) is why key exchange comes first.** Traffic recorded today can be decrypted once a cryptographically relevant quantum computer (CRQC) exists. Signatures only need to be quantum-safe before such a machine exists, because a forged signature cannot reach back in time.
2. **Estimates of when Q-Day could arrive have moved earlier.**
   - Google's Craig Gidney estimated in May 2025 that RSA-2048 could be broken with under one million physical qubits in under a week. In that preprint (arXiv:2505.15917, 21 May 2025) he noted that his 2019 estimate with Ekerå was eight hours on 20 million noisy qubits.
   - A February 2026 "Pinnacle" architecture preprint claimed under 100,000 qubits.\[3\]
   - Google then set 2029 as the deadline for its own post-quantum migration.\[4\]
   - Today's hardware is still far off. A Sandia benchmark with Quantinuum and NVIDIA (arXiv:2609.12146, 10 September 2026) ran on up to eight encoded logical qubits on Quantinuum's Helios-1 and concluded that computational capability "must grow by 5 orders of magnitude." By comparison, Gidney's design needs about 1,400 logical qubits for RSA-2048, according to the qdayiscoming.com tracker.
3. **Server-side TLS is mostly a version problem, not a configuration problem.** OpenSSL 3.5 (LTS, released 8 April 2025, supported to April 2030)\[5\] puts X25519MLKEM768 first in its default group list.\[6\]\[7\] Nginx's default `ssl_ecdh_curve auto` inherits that list.\[8\] Ubuntu 22.04/24.04, Debian 12 and RHEL 8 cannot negotiate ML-KEM with stock packages.\[9\]
4. **The shared hosting and cloud picture is mixed.**
   - Already PQ on the visitor-facing edge by default: Cloudflare, Vercel (since 7 November 2025), Netlify, and CloudFront's viewer side (since September 2025).\[10\]\[11\]\[12\]
   - Opt-in: AWS ALB/NLB require a PQ security policy.\[13\]
   - Not yet available: CloudFront-to-origin. AWS lists ML-KEM support there as "coming soon."\[12\]
   - cPanel shared hosting depends entirely on the host's OpenSSL build.
5. **Python is now viable.**
   - Python 3.15.0 was released on 9 October 2026. It added `SSLContext.set_groups()`, `get_groups()` (needs OpenSSL 3.5+) and `SSLSocket.group()` (needs OpenSSL 3.2+).\[14\]\[15\]\[16\]
   - The python.org 3.14/3.15 installers bundle OpenSSL 3.5.x.\[17\]\[18\]\[19\]
   - pyca/cryptography ships ML-KEM and ML-DSA: version 47 with AWS-LC/BoringSSL, and version 48+ in the standard wheels via OpenSSL 3.5.\[20\]
6. **Popular scanners can miss PQ.** sslyze 6.x bundles OpenSSL 1.1.1 and cannot see ML-KEM groups.\[21\] testssl.sh 3.2 (when run with a local OpenSSL 3.5) and sslyze 7.0 can.\[22\] Published research shows aggregate TLS grades do not change when PQ is lost, so WebGuard must check the negotiated group explicitly.\[23\]\[24\]

## Details

### 1. The quantum threat: what is and isn't at risk

**Shor's algorithm** solves integer factoring and discrete logarithms in polynomial time on a fault-tolerant quantum computer. It therefore breaks every public-key primitive web security relies on today:\[25\]
- RSA, for both encryption and signatures;
- finite-field Diffie-Hellman;
- ECDH/X25519;
- ECDSA and Ed25519.

The final NIST IR 8547 accordingly lists all of these as quantum-vulnerable at every approved key size, including RSA-3072, P-256 and Ed25519.\[26\]

**Grover's algorithm** gives only a quadratic speed-up for brute-force search. That effectively halves the security of symmetric keys and preimage resistance, and it parallelizes poorly. The practical consequences:
- AES-256 keeps a large margin.
- AES-128 remains acceptable in most guidance.
- SHA-256 and SHA-384 remain fine for integrity, HMAC and hash chains.
- CNSA 2.0 standardizes on AES-256 and SHA-384 for national-security systems, which is a conservative choice rather than evidence that SHA-256 is broken.

Password hashing (Argon2, scrypt, bcrypt) is unaffected in any meaningful way.

**Implications for WebGuard:**
- Already safe: SHA-256 file-integrity baselines, the hash-chained event store, HMAC webhook signatures and AES-GCM session ciphers.
- Exposed: anything that uses RSA/ECC key exchange or signatures. That means TLS handshakes, SSH, JWT signatures (RS256/ES256/EdDSA), certificate chains, DNSSEC and code signing.

**The harvest-now-decrypt-later (HNDL) threat.** An adversary records TLS sessions today and decrypts them once a CRQC exists.\[25\] That is why confidentiality of long-lived data (credentials, PII, logs carried over syslog/TLS, alert contents) is the first priority. The NSA's 2 December 2026 press release puts it bluntly: "Adversaries are already collecting encrypted information to decrypt once the capabilities become available."\[27\]

**Timeline estimates.** No one knows the date, and published estimates disagree widely. All of the figures below are forecasts or resource estimates, not demonstrations.

| Source | Estimate |
|---|---|
| Gidney (Google), May 2025 | RSA-2048 with under 1M physical qubits, under a week of runtime |
| Pinnacle architecture preprint, Feb 2026 | RSA-2048 with under 100,000 physical qubits (preprint, not peer-reviewed) |
| Google Quantum AI, Mar 2026 | 256-bit ECC with under 500,000 physical qubits, in minutes\[3\] |
| Global Risk Institute survey, Mar 2026 | 28–49% chance of a CRQC that breaks RSA-2048 within 24 hours, within 10 years |
| Metaculus forecasters, Oct 2026 | Median November 2033 for factoring the RSA-2048 challenge number\[28\] |
| Google internal deadline, set 25 Mar 2026 | Finish its own migration by 2029\[3\] |
| Sandia/Quantinuum/NVIDIA, Sep 2026 | Best tested machine is >100,000× short of the capacity needed for RSA-2048\[4\] |

My reading of these numbers: a CRQC within roughly 2030–2035 is plausible enough that anything sent today with a confidentiality lifetime longer than about five years should already use hybrid PQ key exchange.

In its December 2026 advisory, the NSA also cited unspecified "recent discoveries" disclosed by "Frontier SI companies" that "impact the security of some cryptographic systems currently in use."\[27\] A joint ONCD/NSA/CISA statement said these advances "do not present an immediate and widespread threat."\[29\] Treat that item as unexplained and still developing.

### 2. Standards status (as of December 2026)

| Item | Status |
|---|---|
| FIPS 203 ML-KEM (Kyber) | Final, 13 Aug 2024. Parameter sets ML-KEM-512/768/1024\[25\]\[30\] |
| FIPS 204 ML-DSA (Dilithium) | Final, 13 Aug 2024 |
| FIPS 205 SLH-DSA (SPHINCS+) | Final, 13 Aug 2024. Hash-based, conservative, large signatures |
| FIPS 206 FN-DSA (Falcon) | In development. No public draft as of late 2026, and NIST has announced no date (secondary sources conflict, see Caveats)\[31\]\[32\] |
| HQC (backup KEM, expected FIPS 207) | Selected 11 Mar 2025. NIST planned a draft about a year later and a final in 2027, but no draft had been published as of October 2026\[33\]\[34\] |
| Additional signatures on-ramp | Nine candidates advanced to a third round (NIST IR 8610, May 2026). None is approved\[35\] |
| NIST IR 8547 (transition) | Final, 27 Oct 2026. Quantum-vulnerable signature and key-establishment algorithms are deprecated after 2030 and disallowed after 2035\[32\]\[36\] |
| US policy | EO 14412 (June 2026) and OMB M-26-15 (24 Jun 2026). Federal high-value and high-impact systems must use PQ key establishment by 31 Dec 2030\[36\]\[37\]\[38\] |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384. Browsers, servers and cloud: "support and prefer" by 2025, exclusive use by 2033. Software/firmware signing: exclusive by 2030. Networking equipment: exclusive by 2030. New NSS acquisitions must be compliant from 1 Jan 2027. All NSS quantum-resistant by 2035\[39\]\[40\] |
| NSA advisory, 2 Dec 2026 | "Immediate Actions to Push Toward Post-Quantum": inventory dependencies, assess risk, triage and implement; prioritize cryptographic agility\[27\] |
| UK NCSC (20 Mar 2025) | Discovery and initial plan by 2028; highest-priority migration by 2031; complete migration by 2035.\[41\] The NCSC expects small organizations to receive PQC largely through supplier updates\[42\]\[43\] |
| EU coordinated roadmap (June 2025) | Member states to begin by 2026; high-risk and critical infrastructure by end of 2030; as much as feasible by 2035 (from secondary summaries)\[44\] |

The final IR 8547 matters even outside government. Vendors and auditors will treat "2030 deprecated, 2035 disallowed" as the default schedule for RSA/ECC everywhere, including commercial TLS libraries and compliance frameworks. Note that NSA CNSA 2.0 does not require hybrids.\[40\] The IETF and most commercial deployments do use hybrids.

### 3. PQC in TLS and on the web today

**The protocol is now an RFC.** RFC 10024 ("PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3", Proposed Standard, August 2026) defines three groups:\[45\]\[46\]\[47\]
- X25519MLKEM768, codepoint 0x11EC (4588), marked Recommended "Y" in the IANA registry;\[48\]\[49\]
- SecP256r1MLKEM768 (0x11EB);\[16\]
- SecP384r1MLKEM1024 (0x11ED).\[16\]

The two NIST-curve hybrids are Recommended "N", which reflects IETF consensus rather than a weakness.\[49\] Details:
- The client key share for X25519MLKEM768 is 1,216 bytes: 1,184 bytes of ML-KEM encapsulation key plus 32 bytes of X25519.\[46\]
- The combined shared secret is 64 bytes.\[50\]
- The groups exist only in TLS 1.3. TLS 1.2 connections can never be PQ.\[30\]
- For FIPS compliance, the ML-KEM half must be the certified component in X25519MLKEM768. In the NIST-curve hybrids, the ECDHE half is the one that must be certified.\[50\]

**Clients.**
- Browsers: Chrome 131+, Edge 131+, Firefox 132+ and Safari 26+ (iOS/macOS 26) send X25519MLKEM768 by default.\[48\]\[51\]\[52\]
- Libraries: OpenSSL 3.5+ clients send key shares for both X25519MLKEM768 and X25519 by default. Go 1.24+, BoringSSL, AWS-LC, rustls, GnuTLS 3.8.8+ and recent Node.js do the same.\[45\]\[48\]\[53\]
- Traffic share: Cloudflare said in June 2026 that "over two-thirds of browser traffic" to its network is protected with post-quantum encryption, and its September 2026 blog put the figure at about 70%. Third-party analysis of Radar puts human HTTPS requests at 71.2% and all requests at 59.55% for October 2026.\[54\] iOS jumped from 8.43% to 83% after the Safari 26 release.\[54\]

**Origins lag far behind.** TechnologyChecker.io's analysis of Cloudflare Radar puts origins supporting X25519MLKEM768 at 18.3% in October 2026. The client side is solved. The gap is servers like yours.

**CDNs and platforms.**

| Platform | Visitor → edge | Edge → your origin | Action for you |
|---|---|---|---|
| Cloudflare | Hybrid PQ on all domains | Uses PQ if the origin supports it (opt-in preference API available) | Make your origin OpenSSL 3.5+\[55\]\[56\] |
| Vercel | X25519MLKEM768 by default since 7 Nov 2025 | Your Functions' outbound connections depend on the runtime | None for static/edge sites\[10\] |
| Netlify | Hybrid ML-KEM on every site by default (53% of edge traffic at announcement) | Proxied origins are "yours to upgrade" | Upgrade any proxied origins\[11\] |
| AWS CloudFront | On by default in every security policy, TLS 1.3 only | Not supported yet ("coming soon") | Log the `CloudFront-Viewer-TLS-Details` header to measure PQ share\[12\] |
| AWS ALB/NLB | Off until you pick a PQ policy, e.g. `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | Backend uses PQ when the listener policy has it | Change the listener policy; CLI/CFN/CDK default to `ELBSecurityPolicy-2016-08`\[57\]\[58\] |
| API Gateway | REST APIs only, with a PQ policy | Egress is TLS 1.2, so no PQ | Avoid it for sensitive backends or accept the gap\[57\] |
| Fastly / Akamai | Reported on by default (Fastly for TLS 1.3 clients since 2 Apr 2025; Akamai for Enhanced and Standard TLS hostnames), per TechnologyChecker.io; not vendor-confirmed here | Not verified | Confirm with the vendor and test with the scanner check below |

**PQ certificates and signatures: not on the public web yet.**
- Chrome said on 27 February 2026 that it has "no immediate plan to add traditional X.509 certificates containing post-quantum cryptography to the Chrome Root Store." It will do so only "as a last resort."\[2\]\[59\]
- Chrome is instead building **Merkle Tree Certificates (MTCs)**, specified in the IETF PLANTS working group (draft-ietf-plants-merkle-tree-certs-08, 2 November 2026). The CA signs one tree head covering millions of certificates, and the server sends a compact inclusion proof.\[2\]\[59\]
- Chrome's draft Quantum-resistant Root Program policy (v0.4.0, 28 October 2026) targets a separate MTC-only root store around Q3 2027. Test-operator applications opened in July 2026.\[59\]\[60\]\[61\]
- Netlify reports that Chrome and Let's Encrypt plan to start rolling out PQ certificates in 2027.\[11\]

The reason is size. A typical connection carries more than 5 signatures and 2 public keys.\[2\] An ML-DSA-65 signature is about 3.3 KB and a public key about 1.95 KB, so drop-in PQ X.509 chains would add tens of kilobytes to every handshake. ML-DSA does work in X.509 for private PKI: it is supported in OpenSSL 3.5 and pyca/cryptography 49+.\[20\] You do not need to act on authentication for public sites until MTCs ship.

**Performance and middleboxes.**
- The roughly 1.2 KB hybrid key share pushes the ClientHello past a single typical packet, so it is split across TCP segments (or across multiple QUIC packets).
- Some older middleboxes, firewalls and DPI appliances mishandle that and drop or reset the connection. This was the main breakage during Chrome's 2023–2024 rollout.
- Compute cost is negligible on servers. ML-KEM is faster than X25519.
- The bandwidth cost is about 1.1 KB upstream and about 1.1 KB downstream per full handshake.
- One reported pitfall: some bot-management heuristics treated a PQ key share from non-browser clients as anomalous. A Home Assistant integration PR documents Cloudflare returning 403 to a Python client offering X25519MLKEM768. The developer's workaround was to pin X25519 for that one endpoint.\[62\] That is anecdotal, but it is a reason to keep a per-destination override.

### 4. Server-side implementation

**Version requirements.**

| OS | OpenSSL | Stock Nginx negotiates X25519MLKEM768? |
|---|---|---|
| Ubuntu 26.04 LTS | 3.5.5 | Yes, no configuration needed\[9\] |
| Debian 13 (trixie) | 3.5.x (3.5.9 reported)\[63\] | Yes\[64\] |
| RHEL 10.1+ / AlmaLinux 10.x | 3.5.x | Yes. The DEFAULT crypto-policy prefers hybrid groups from 10.1\[9\] |
| RHEL 9.7 / Alma 9.7 | 3.5.x reported | Depends on crypto-policy, so test\[6\] |
| Ubuntu 22.04/24.04, Debian 12, RHEL 8 | 1.1.1–3.2\[63\] | No. Canonical has said it will not backport PQ to 24.04; upgrade instead\[9\]\[65\] |

Workarounds for older OSes:
- the official `nginx:1.29-alpine` container image, which uses OpenSSL 3.5;\[66\]
- nginx.org or third-party packages built against OpenSSL 3.5;
- building Nginx with `--with-openssl=../openssl-3.5.x`.\[67\]

The oqs-provider for OpenSSL 3.0–3.4 is a research/prototyping path. Avoid it in production now that native support exists.

**Nginx** (TLS termination in front of the aiohttp WAF):

```nginx
# Requires nginx linked against OpenSSL >= 3.5 (check: nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*')
ssl_protocols TLSv1.2 TLSv1.3;

# Option A (preferred): leave ssl_ecdh_curve unset (= auto) -> OpenSSL 3.5 default list,
# which already puts X25519MLKEM768 first.

# Option B: explicit list, PQ hybrid in its own top preference tier
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;
# (equivalent: ssl_conf_command Groups X25519MLKEM768/X25519:prime256v1:secp384r1;)

# Log what was negotiated, so WebGuard's log analyzer can compute PQ share:
log_format tls_pq '$remote_addr [$time_local] "$host" $ssl_protocol $ssl_cipher $ssl_curve';
access_log /var/log/nginx/tls_pq.log tls_pq;

# Nginx -> upstream WAF over TLS (only if you re-encrypt to the WAF):
proxy_ssl_conf_command Groups X25519MLKEM768:X25519;
```

Critical pitfalls:
1. Nginx passes the list straight to OpenSSL. On OpenSSL below 3.5, an unknown group name makes `nginx -t` fail with `SSL_CTX_set1_curves_list(...) failed`, and Nginx will not start.\[8\]\[68\] Gate the change on the version.
2. On OpenSSL 3.5+, an old "hardening" line such as `ssl_ecdh_curve X25519:prime256v1;` silently disables PQ for every client.\[6\]\[63\] Your SSL Labs-style grade will not change.
3. Secondary sources report CVE-2026-2673 in OpenSSL 3.5/3.6: a group list using the `DEFAULT` keyword could lose its tuple structure and fail to negotiate the hybrid.\[22\] Keep OpenSSL patched and verify after every update.

**Apache httpd** (2.4 with mod_ssl linked to OpenSSL 3.5+):

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:prime256v1:secp384r1
```

**System-wide OpenSSL default** (for other daemons such as Postfix or rsyslog that read openssl.cnf):

```ini
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = X25519MLKEM768:X25519:secp256r1:secp384r1
```

On RHEL, use crypto-policies (`update-crypto-policies`) rather than editing openssl.cnf directly.

**Verification:**

```bash
# Client must be OpenSSL >= 3.5
openssl s_client -connect example.com:443 -servername example.com \
  -groups X25519MLKEM768 -tls1_3 -brief </dev/null 2>&1 | grep -i group
# Expect: Negotiated TLS1.3 group: X25519MLKEM768

curl -sv --curves X25519MLKEM768 https://example.com -o /dev/null 2>&1 | grep -i 'SSL connection'
openssl list -tls1_3 -tls-groups   # what your local build supports
```

You can also check:
- Chrome DevTools → Security tab, which shows the key exchange as X25519MLKEM768;
- the Cloudflare Radar host test at radar.cloudflare.com/post-quantum, or its API at `/post_quantum/tls/support`.\[69\]

If a client succeeds with `-groups X25519` but fails with `-groups X25519MLKEM768`, something on the network path is breaking large ClientHellos.\[13\]

**Shared hosting / cPanel.** You cannot change OpenSSL yourself. The options are:
- ask the host whether its Apache/LiteSpeed/Nginx build uses OpenSSL 3.5+ (cPanel builds vary);
- put Cloudflare (or another PQ-by-default CDN) in front, which protects the visitor-to-edge leg;
- accept that the edge-to-origin leg stays classical until the host upgrades.

WebGuard's scanner should report each leg separately.

**Cloud.**
- AWS: CloudFront is PQ by default for visitors but classical to origin.\[12\] Switch ALB listeners to the PQ policy in IaC. For SDK traffic to AWS APIs, use runtimes with OpenSSL 3.5 / AWS-LC.
- Vercel and Netlify: nothing to do for the edge.

### 5. Python implementation options

**Standard library `ssl` (recommended path).**
- Python 3.15.0 (released 9 October 2026; 3.15.1 on 21 October, 3.15.2 on 25 October) adds:\[70\]\[71\]
  - `SSLContext.set_groups(groups)`, which takes an OpenSSL group-list string, supports PQ and finite-field groups, and controls which key shares are sent;\[72\]
  - `SSLContext.get_groups(*, include_aliases=False)`, which needs OpenSSL 3.5+;\[73\]
  - `SSLSocket.group()`, which needs OpenSSL 3.2+;\[72\]
  - `SSLSocket.server_sigalg()`, `client_sigalg()`, `set_server_sigalgs()`/`set_client_sigalgs()`, and `ssl.get_sigalgs()` (OpenSSL 3.4+).\[70\]\[74\]
- 3.15.1 fixed a crash in `group()` on session-less objects (gh-155782), so require at least 3.15.1.\[14\]\[73\]
- The python.org macOS and Windows installers for 3.14 and 3.15 bundle OpenSSL 3.5.x (3.5.8 in August 2026, moving to 3.5.10 in December 2026).\[17\]\[18\] Linux builds use the system OpenSSL, so on Debian 12 or Ubuntu 24.04 you get no PQ regardless of Python version.
- The 3.13 builds used OpenSSL 3.0.x through August 2026. A backport to 3.5 was in progress, but treat 3.13 as unverified.\[18\]\[75\]
- On Python ≤3.14, `set_ecdh_curve()` accepts only a single curve name, so it cannot enable PQ.\[76\]\[77\] It can, however, silently remove PQ by pinning one classical curve. Leave defaults alone on 3.13/3.14 linked to OpenSSL 3.5, and you still get X25519MLKEM768.\[16\]\[78\]

```python
import ssl, sys

PQ_GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"

def make_client_ctx(require_pq: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if hasattr(ctx, "set_groups") and ssl.OPENSSL_VERSION_INFO >= (3, 5):
        if require_pq:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_groups("X25519MLKEM768")
        else:
            ctx.set_groups(PQ_GROUPS)
    elif require_pq:
        raise RuntimeError(f"PQ required but runtime is {sys.version.split()[0]} / {ssl.OPENSSL_VERSION}")
    return ctx
```

Wrap `set_groups` in try/except. FIPS-mode or vendor OpenSSL builds can reject ML-KEM names: Splunk's FIPS runtime raises `SSLError` on `set_groups("X25519MLKEM768:...")`.\[79\] Fall back to defaults and record a finding when that happens.

**aiohttp.** Pass the context with `aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx))` or per request with `ssl=ctx`.\[80\] With `ssl=True`, aiohttp uses `ssl.create_default_context()` and inherits OpenSSL's defaults, which are PQ on OpenSSL 3.5.\[81\] The same context is also used for HTTPS proxy tunnels.\[82\] To log the negotiated group, read the transport's `ssl_object` (`resp.connection.transport.get_extra_info("ssl_object").group()` on 3.15+). The aiohttp documentation does not mention PQ specifically; the behaviour is inherited from `ssl`. The WAF server side does not need PQ itself, because Nginx terminates TLS. Only the Nginx→WAF hop matters if you re-encrypt, and on loopback or a private network that hop can stay plaintext.

**pyca/cryptography** (for PQ primitives outside TLS):

| Version | Date | PQ change |
|---|---|---|
| 47.0.0 | 24 Apr 2026 | ML-KEM and ML-DSA modules, AWS-LC/BoringSSL backends only\[20\] |
| 48.0.0 | 4 May 2026 | ML-KEM/ML-DSA on OpenSSL 3.5+, so available in the standard PyPI wheels. Work by Trail of Bits, funded by the Sovereign Tech Agency\[20\]\[83\] |
| 49.0.0 | 12 Jun 2026 | Sign and verify X.509 certificates, CSRs and CRLs with ML-DSA |
| 50.0.0 | 31 Jul 2026 | `MLDSAMuHasher` (external-mu)\[20\] |
| 51.0.0 | late 2026 | Wheels built with OpenSSL 4.1.1; X.509 verification accepts ML-DSA-44/65/87 (RFC 9881); ssh-mldsa44-ed25519 key support\[84\]\[85\] |

Pin `cryptography>=48` if WebGuard ever signs baselines or tokens with ML-DSA. The maintainers warn that not all features are guaranteed when building against arbitrary OpenSSL versions.\[86\]

**liboqs-python / pqcrypto.** The Open Quantum Safe project positions liboqs for prototyping and research, not production. It has no FIPS validation, and its algorithm set changes quickly. pqcrypto-style wrappers around reference C code have similar caveats. Use them only for experiments, for example HQC tests once FIPS 207 appears.

**Safety caveats.**
- Prefer implementations in maintained libraries (OpenSSL 3.5, AWS-LC, BoringSSL).
- AWS-LC has FIPS 140-3 validation that includes ML-KEM.\[87\] OpenSSL 3.5's FIPS provider status should be checked for your build.
- Do not hand-roll ML-KEM or ML-DSA. ML-DSA signing and FN-DSA's floating-point sampling are notoriously sensitive to side channels.
- Reports of bugs in HQC implementations (Quarkslab, 2025) are a reminder that new code needs time to mature.\[88\]

### 6. Detecting and scanning PQ readiness

**Techniques, best first:**
1. **Python 3.15 + OpenSSL 3.5 handshake probe.** This is native to WebGuard and is described below.
2. **`openssl s_client -groups X25519MLKEM768 -tls1_3`.** Parse `Negotiated TLS1.3 group`.
3. **testssl.sh 3.2+** with a local OpenSSL 3.5 build. It reports "KEMs offered: X25519MLKEM768", but its aggregate grade does not change when PQ is missing.\[21\]\[23\]
4. **sslyze 7.0 (November 2026)** has a `--supported_groups` check that covers PQ groups. sslyze 6.x (bundled OpenSSL 1.1.1) shows nothing and can even discard servers that accept only PQ groups.\[22\]\[89\]
5. **sslscan 2.2.x** enumerates groups correctly.\[90\]
6. **Cloudflare Radar.** It offers a host test and an API, plus aggregate origin statistics.\[69\]

**Probe design.** Run three handshakes per host:
- (a) client default groups;
- (b) `X25519MLKEM768` only, with TLS 1.3;
- (c) classical only (`X25519:secp256r1`).

Then classify the result:
- **PQ-preferred:** (a) negotiates the hybrid.
- **PQ-capable, not preferred:** (a) is classical but (b) succeeds. Cause: a pinned list that puts classical first, which triggers a HelloRetryRequest.
- **Classical-only:** (b) fails.
- **PQ-only:** (c) fails, which is a compatibility risk.

Record the cert signature algorithm, key type and size, and chain, because those are what the 2030/2035 deadlines apply to.

**Crypto inventory / CBOM.**
- The NCSC's 2028 milestone, the NSA's December 2026 advisory and NIST's SP 1800-38 series all start with discovery.
- CycloneDX (version 1.6 onward) defines a Cryptographic Bill of Materials (CBOM). It describes algorithms, protocols, certificates and keys as components with properties such as primitive, parameter set, NIST quantum security level and certificate expiry.
- Have WebGuard emit a CycloneDX CBOM per site and per WebGuard host from the scanner and config parsers. Include TLS groups, cipher suites, cert algorithms, SSH host keys and KEX, JWT `alg` values, webhook HMAC algorithms and file-integrity hashes.

**Crypto-agility principles:**
- Algorithm names live in configuration, never hard-coded.
- Every stored artifact carries an algorithm identifier. Examples: `sha256:` prefixes on baselines, `alg` in event-chain records, key IDs on signatures.
- Support two algorithms in parallel during a transition.
- Have a tested runbook for swapping algorithms.

NIST selected HQC precisely so that lattice-based ML-KEM can be replaced if it is ever broken.\[91\]

### 7. Other parts of the stack

- **SSH.** OpenSSH history:
  - 9.0 (April 2022) made sntrup761x25519-sha512 the default;\[92\]
  - 9.9 (September 2024) added mlkem768x25519-sha256;\[93\]
  - 10.0 (9 April 2025) made mlkem768x25519-sha256 the default;\[94\]
  - 10.1 (6 October 2025) prints "WARNING: connection is not using a post-quantum key exchange algorithm" (the `WarnWeakCrypto` option, on by default);\[93\]
  - 10.5 (August 2026) adds mlkem768nistp256-sha256.\[93\]

  Ubuntu 26.04 ships 10.2 and Debian 13 ships 10.0.\[95\]\[96\] Recommended server config: `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256`. SSH host and user keys are still classical (Ed25519).\[94\] That is acceptable for now because authentication is not exposed to HNDL. pyca 51 can already handle `ssh-mldsa44-ed25519` keys,\[85\] but treat PQ SSH keys as experimental.
- **JWT/JOSE.**
  - RFC 9964 (May 2026) registers ML-DSA-44/65/87 for JWS, with a new `AKP` key type. HashML-DSA is not used.\[97\]\[98\]
  - Composite ML-DSA plus ECDSA/EdDSA JOSE algorithms are still a draft (draft-ietf-jose-pq-composite-sigs-07, November 2026).\[99\]
  - There is no PQ JWE. The JOSE PQ-KEM draft narrowed its scope to COSE only in mid-2026, and the HPKE-based path is still in drafts.\[97\]
  - Vercel is moving the OIDC tokens it issues to ML-DSA.\[10\]
  - For WebGuard's JWT linter, recognise `ML-DSA-44/65/87` as valid PQ algorithms, flag RS/ES/EdDSA as "quantum-vulnerable (deprecated after 2030 per NIST IR 8547)" at informational severity, and keep enforcing RFC 8725 rules (no `none`, explicit `alg` allow-lists). Do not require PQ JWTs yet. Large ML-DSA signatures (about 2.4–4.6 KB) can break headers and cookies.
- **Code signing and file integrity.** SHA-256 baselines and HMAC remain sound. If you sign baselines or releases, the conservative PQ options are hash-based signatures:
  - LMS/XMSS (stateful), which CNSA 2.0 approves for firmware and software signing. You must never reuse a state.
  - SLH-DSA (stateless, FIPS 205).
  - ML-DSA via pyca/cryptography ≥48.

  A practical hybrid: sign the baseline manifest with both Ed25519 and ML-DSA-65 and store both signatures.
- **VPN.**
  - OpenVPN with OpenSSL 3.5 negotiates X25519MLKEM768 (`tls-groups`).\[100\]
  - AWS Site-to-Site VPN added ML-KEM as an additional IKEv2 key exchange in November 2026, as an opt-in tunnel option.\[13\]
  - WireGuard itself is classical (Curve25519). The standard mitigation is a pre-shared symmetric key (PSK) layered on the handshake, either distributed out of band or rotated by tools such as Rosenpass. WireGuard specifics were not verified in this research.
- **Email.** SMTP STARTTLS benefits automatically when both MTAs link OpenSSL 3.5. Measurement research (2026) shows that Postfix and Exim negotiate hybrid groups by default under OpenSSL 3.5, while many mail providers and security gateways do not.\[101\] Opportunistic STARTTLS downgrade is a bigger risk than quantum, so keep MTA-STS/DANE.
- **DNSSEC.** No PQ algorithm is standardized for DNSSEC. Signature size is a serious problem for UDP DNS, and the work is experimental. Nothing to do yet beyond inventory (not verified in depth here).
- **Password hashing.** Unaffected.

### 8. Risks, pitfalls and migration guidance

- **Hybrid vs pure PQ.** Use hybrid (X25519MLKEM768) by default. It stays secure as long as either component holds, and IANA marks it Recommended while pure ML-KEM groups are Recommended "N". Ubuntu deliberately kept hybrid as its default for this reason.\[49\]\[65\] Pure ML-KEM-1024 is relevant only for CNSA 2.0 customers.
- **Compatibility.** Never configure PQ-only on public sites.\[102\] Keep X25519 and P-256 fallbacks. TLS 1.2 clients can never be PQ, so pushing TLS 1.3 adoption helps.
- **Silent loss.** The most common failure is invisible: a copied hardening line, a load-balancer default policy, or an older OS image. Monitor the negotiated group continuously rather than checking once.
- **Size.** Key exchange adds about 1.1 KB in each direction, which is fine. Signatures and certificates would add far more, which is why the Web PKI is waiting for MTCs.
- **Prioritization.** Confidentiality (key exchange) first. Long-lived signing roots and code signing second. Web PKI certificates last, when browsers are ready.

**Phased plan for a small organization with a handful of sites:**

| Phase | When | Actions |
|---|---|---|
| 0. Inventory | Now (Q1 2027) | Run WebGuard's PQ scan on every hostname. Produce a CBOM. List TLS termination points per site (CDN, LB, Nginx, cPanel) and the OS/OpenSSL version of each |
| 1. Key exchange | Q1–Q2 2027 | Move VPSes to Ubuntu 26.04/Debian 13/RHEL 10.1+. Remove pinned groups. Switch ALB listeners to PQ policies. Put cPanel sites behind a PQ CDN where possible. Upgrade OpenSSH to 10.x. Move WebGuard to Python 3.15.1+ |
| 2. Monitor and harden | 2027 | Track the PQ share from `$ssl_curve` logs and alert on regressions. Ask hosts and vendors for PQ roadmaps, following the NCSC/NSA "ask your vendors" approach |
| 3. Signatures (private) | 2027–2029 | Add dual (Ed25519 + ML-DSA) signatures on integrity baselines and releases. Pilot ML-DSA in any private PKI or mTLS. Add PQ JWT verification support |
| 4. Web PKI | When MTC/PQ certificates ship (2027+) | Adopt them through your ACME CA and CDN. Retire RSA/ECC-only paths before the 2030 deprecation and 2035 disallowance dates |

## Recommendations for WebGuard

**(a) New scanner checks (site scanner module)**
1. `tls.pq_kex`: the three-handshake probe from section 6. Severity:
   - classical-only = **medium** ("HNDL exposure"), rising to high for sites handling credentials or PII;
   - PQ-capable but not preferred = low;
   - PQ-only = low (compatibility).

   Implement it with Python 3.15 `set_groups()`/`SSLSocket.group()`. If the runtime lacks them, fall back to `openssl s_client` from an OpenSSL 3.5 binary and parse the output.
2. `tls.pq_path`: report each hop separately (visitor→CDN, CDN→origin, LB→target). Probe the origin IP directly; this reuses your existing origin-exposure check. Flag the "PQ at edge, classical at origin" pattern typical of CloudFront and cPanel-behind-Cloudflare setups.
3. `tls.cert_quantum_vulnerable`: an informational finding that records the signature algorithm and key, with the IR 8547 date ("deprecated after 2030"). It is not an error, because there is no remedy yet.
4. `tls.version`: TLS 1.2-only is already a finding. Annotate it with "cannot be PQ."
5. `ssh.pq_kex`: check open port 22 for an mlkem768x25519-sha256 or sntrup761 offer, using the KEXINIT banner exchange, which needs no authentication.
6. `config.pinned_groups`: on hosts you control, lint Nginx/Apache configs for `ssl_ecdh_curve` or `Groups` lists that omit X25519MLKEM768 on OpenSSL 3.5+, or that include it on OpenSSL <3.5, which would stop Nginx from starting.
7. `jwt.alg_quantum_vulnerable` in the API guard: an informational finding, and accept RFC 9964 `ML-DSA-*` algorithms.
8. Optional: query the Cloudflare Radar `/post_quantum/tls/support` API as a second opinion, with rate-limiting and opt-in.

**(b) Hybrid PQ TLS on your servers in front of the WAF**
- Terminate on Nginx linked to OpenSSL ≥3.5. Leave `ssl_ecdh_curve` at auto, or use `X25519MLKEM768/X25519:prime256v1:secp384r1`. Keep TLS 1.2 as a fallback.
- Add `$ssl_curve` to the log format and have the log analyzer compute a per-site PQ share. Alert if it drops (for example, more than 20 points week over week), because that usually means a config or OS regression.
- If Nginx→WAF crosses a network, re-encrypt with `proxy_ssl_conf_command Groups X25519MLKEM768:X25519`. On loopback, keep plaintext.
- Gate config deployment on `nginx -V` showing OpenSSL ≥3.5 and on `nginx -t` passing.

**(c) WebGuard's own outbound connections**
- Runtime: Python **3.15.1+**, linked to OpenSSL ≥3.5. Use the python.org build, the Ubuntu 26.04/Debian 13 system Python, or a container. Fail the health monitor (warning) if `ssl.OPENSSL_VERSION_INFO < (3, 5)`.
- Build one shared `make_client_ctx()` (section 5) and use it for:
  - aiohttp webhooks and feed downloads (CISA KEV, EPSS);
  - TLS syslog (`ssl.wrap_socket` via the same context);
  - `smtplib.SMTP.starttls(context=ctx)`.
- Default to *prefer* PQ. Allow per-destination `require_pq: true` or `pin_classical: true` in YAML, to handle broken middleboxes or bot-filter false positives.
- Log `SSLSocket.group()` for every outbound connection into the hash-chained event store. That gives you continuous evidence of which destinations are still classical. Feed it into the CBOM.
- Keep webhook HMAC-SHA256 and the SHA-256 hash chain as they are. Optionally add an `alg` field to each record now, for agility.

**(d) Crypto inventory and agility features**
- A `webguard cbom` command that emits a CycloneDX CBOM. Cover the scanned sites (TLS groups, certificates, SSH) and WebGuard itself (Python/OpenSSL versions, contexts, HMAC/hash algorithms, JWT keys).
- A central `crypto:` YAML section that holds allowed groups, signature algorithms and hash algorithms. All modules read it, and nothing is hard-coded.
- Store algorithm identifiers alongside every digest and signature (`sha256:`, `ed25519+mldsa65:`) so baselines can be re-signed without a schema migration.
- A "PQ readiness" dashboard metric per site, mapped to the NCSC 2028/2031/2035 and NIST 2030/2035 milestones.
- Optional and later: dual-sign file-integrity baselines (Ed25519 + ML-DSA-65 via `cryptography>=48`). Verify both, and alert if either fails.

**(e) What to avoid or postpone**
- **Avoid:**
  - PQ-only TLS (`Groups X25519MLKEM768` alone) on public sites;
  - oqs-provider or liboqs in production;
  - hand-written ML-KEM/ML-DSA;
  - Python ≤3.14 `set_ecdh_curve()` calls, which can silently disable PQ;
  - treating an "A+" grade from a classical scanner as proof of PQ.
- **Postpone:**
  - PQ/ML-DSA X.509 certificates for public sites, until MTCs or CA support arrive (2027+);
  - PQ JWTs for production tokens, until verifier ecosystems catch up (RFC 9964 is final, composite is a draft);
  - PQ JWE (no standard);
  - FN-DSA and HQC (not yet published as standards);
  - PQ SSH host keys;
  - PQ DNSSEC.
- **Don't bother:** "quantum-proofing" SHA-256, HMAC, AES-256 or Argon2/bcrypt.

## Caveats

- **Uncertain or conflicting status.** Some secondary sources claim FIPS 206 had a public draft (dates of 2023 or late 2024 are cited).\[103\]\[104\] More careful trackers that checked NIST's site and the Federal Register, plus summaries of the final IR 8547, say no public draft existed as of October–November 2026.\[31\]\[32\]\[34\] I treat FN-DSA as unpublished. HQC/FIPS 207 is also unpublished, so NIST's 2027 final date for it is a plan, not a commitment.\[105\]
- **Statistics.** The 70% figure comes from Cloudflare's own blog.\[106\] The 71.2%, 59.55% and 18.32% figures come from a third-party analysis of Cloudflare Radar data.\[54\] Netlify's 53% is self-reported.\[11\] All of them describe Cloudflare's (or Netlify's) vantage point, not the whole internet.
- **Unverified here:** Fastly and Akamai PQ defaults (TechnologyChecker.io reports both as on by default, citing Fastly's blog and Akamai TechDocs, but I did not confirm this with the vendors); WireGuard/Rosenpass specifics; DNSSEC PQ drafts; whether released Python 3.13.x installers already bundle OpenSSL 3.5; the full text of the NSA's 2 December 2026 advisory (summarized from the press release and secondary reports); CVE-2026-2673 details; and the RHEL 9.x OpenSSL version. Several configuration details come from reputable practitioner guides rather than official vendor documentation. Always confirm with `nginx -V`, `openssl version` and a live handshake test.
- **Fast-moving items:** MTC drafts (now at -08), Chrome's quantum-resistant root program (draft policy v0.4.0), the JOSE composite and PQ-KEM drafts, AWS CloudFront origin PQ ("coming soon"), and the NSA's "Frontier SI" disclosure. Re-check them quarterly. Quantum timeline estimates are forecasts and have consistently moved earlier.

## Sources

1. [X25519MLKEM768 Explained: Hybrid Post-Quantum Key Exchange in TLS 1.3](https://aviatrix.ai/learn-center/pqc/x25519mlkem768/)
2. [Moving Forward, Together](https://googlechrome.github.io/chromerootprogram/moving-forward-together/)
3. [When is Q-Day? What Google, Microsoft and experts say](https://andesqubit.com/en/blog/when-is-q-day/)
4. [Q-Day Timeline 2026: Expert Estimates and Deadlines, Tracked](https://qdayiscoming.com/articles/q-day-timeline)
5. [OpenSSL](https://en.wikipedia.org/wiki/OpenSSL)
6. [Visitors Already Use Post-Quantum TLS. Most Servers Do Not](https://privatedevops.com/articles/post-quantum-tls-origin-servers)
7. [OpenSSL post-quantum: ML-KEM, ML-DSA and SLH-DSA in 3.5](https://secria.me/blog/openssl-post-quantum/)
8. [How to enable post-quantum TLS (X25519MLKEM768) on nginx](https://ather-quantum.com/guides/enable-x25519mlkem768-nginx?lang=en)
9. [Post-Quantum TLS Support: RHEL, Ubuntu, Debian NGINX \[2026\]](https://www.getpagespeed.com/server-setup/nginx/post-quantum-tls-support-rhel-ubuntu-debian)
10. [Vercel’s response to the NSA guidance on post-quantum cryptography](https://vercel.com/blog/vercels-response-to-the-nsa-guidance-on-post-quantum-cryptography)
11. [Netlify’s post-quantum posture](https://www.netlify.com/blog/netlify-post-quantum-posture/)
12. [AWS post-quantum TLS: CloudFront on, ALB off](https://creuto.com/aws-post-quantum-tls-load-balancers)
13. [How to prepare for the post-quantum cryptography era on AWS - DEV Community](https://dev.to/nahuel990/how-to-prepare-for-the-post-quantum-cryptography-era-on-aws-b27)
14. [Changelog — Python 3.15.2 documentation](https://docs.python.org/3/whatsnew/changelog.html)
15. [gh-136306: Add support for SSL groups by ronf · Pull Request #136307 · python/cpython · GitHub](https://github.com/python/cpython/pull/136307)
16. [X25519MLKEM768: How to Enable and Test Post-Quantum TLS](https://qunoq.com/blog/enable-post-quantum-tls-x25519mlkem768)
17. [Update OpenSSL 3.5.10 (December 2026) · Issue #162936 · python/cpython · GitHub](https://github.com/python/cpython/issues/162936)
18. [Update OpenSSL (August 2026) · Issue #156369 · python/cpython · GitHub](https://github.com/python/cpython/issues/156369)
19. [Update OpenSSL (June 2026) · Issue #151159 · python/cpython · GitHub](https://github.com/python/cpython/issues/151159)
20. [Changelog — Cryptography 51.0.0-dev1 documentation](https://cryptography.io/en/latest/changelog/)
21. [GitHub - itornaza/pqc-lab: Hands-on post-quantum TLS lab with OpenSSL 3.5: an ML-DSA-65 certificate, hybrid X25519MLKEM768 key exchange, a comparison of nmap, testssl.sh and sslyze on a PQC endpoint, and a CycloneDX CBOM. Every step has the real output and what it means for a PQC readiness assessment. · GitHub](https://github.com/itornaza/pqc-lab)
22. [Post-Quantum Readiness for Application Security: What to Fix First and What Can Wait - DEV Community](https://dev.to/jamilxt/post-quantum-readiness-for-application-security-what-to-fix-first-and-what-can-wait-1bdc)
23. [Nothing Breaks: No Single Peer CanSoundly Gate Post-Quantum Delivery](https://arxiv.org/html/2609.07849v1)
24. [Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery](https://arxiv.org/pdf/2609.07849)
25. [The Colossus with Feet of Clay: Debunking Encrypted Traffic Classifiers under PQC Evolution](https://arxiv.org/pdf/2608.22683)
26. [NIST IR 8547 Final: PQC Transition Deadlines](https://quantumgate.ae/research-insights/nist-ir-8547-final/)
27. [NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security](https://nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/?amp=&amp=)
28. [When Will Quantum Computers Break RSA-2048? Expert Timeline](https://qdayiscoming.com/articles/when-will-rsa-be-broken)
29. [Joint Statement from ONCD, NSA, and CISA on Recent Advances in Cryptographic and Cybersecurity Capabilities \> National Security Agency/Central Security Service \> Press Release View](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
30. [Who Is Actually Post-Quantum? What CloudFront's New Viewer Headers Let You Measure · cloudpunk.blog](https://cloudpunk.blog/post/cloudfront-viewer-tls-details/)
31. [NIST PQC Standards Guide: FIPS 203, 204, 205](https://www.arcqubit.ai/blog/nist-pqc-standards-guide)
32. [FIPS 206 (FN-DSA) Status: Falcon Signatures and What to Expect in 2027](https://quantumsecuritydefence.com/insights/fips-206-fn-dsa/)
33. [NIST Round 4 KEM Candidates: Final Status](https://quantumsequrity.com/blog/nist-round-4-status)
34. [NIST Post-Quantum Standards: Every Algorithm and Status](https://qdaycountdown.com/trackers/nist-post-quantum-standards/)
35. [NIST Post-Quantum Standards Status in 2026](https://neuraparse.com/blog/post-quantum-cryptography-standards-2026/)
36. [NIST IR 8547 Is Final: RSA and ECC Now Have an Expiry Date](https://www.encryptionconsulting.com/nist-ir-8547-final-pqc-transition/)
37. [Urgency From Undisclosed Findings: The NSA’s Immediate-PQC Advisory](https://labs.cloudsecurityalliance.org/research/csa-research-note-nsa-immediate-pqc-directive-private-disclo/)
38. [NIST IR 8547 Final: Post-Quantum Deadlines Become Vendor Requirements](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
39. [NSA Updates CNSA 2.0 After NIST Finalizes PQC Standards](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)
40. [CNSA 2.0 Algorithms and Timeline Explained](https://intellixbom.com/resources/qbom/cnsa-2-0-timeline/)
41. [NSA Urges Immediate Post-Quantum Migration After Undisclosed AI Cryptography Discoveries](https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html)
42. [Post-quantum encryption: NCSC dates 2028, 2031, 2035](https://www.netz-trends.de/uk/ncsc-post-quantum-migration-timeline-2035/)
43. [NCSC PQC Migration Guidance UK: Timelines, NIS Regulations and What to Do Before 2028](https://quantumsecuritydefence.com/insights/ncsc-pqc-migration-guidance-uk/)
44. [Post-Quantum Cryptography Now Has Deadlines · OpenSSL Corporation](https://openssl-corporation.org/blog/post-quantum-cryptography-now-has-deadlines.html)
45. [Is Your API Post-Quantum Ready? How to Test It in 5 Minutes](https://apidog.com/blog/is-your-api-post-quantum-ready/)
46. [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.ietf.org/ietf-ftp/rfc/rfc10024.pdf)
47. [\[TLS\] RFC 10024 on Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.mail-archive.com/tls@ietf.org/msg24740.html)
48. [Post-Quantum TLS: Hybrid Key Exchange - GoodTLS](https://goodtls.com/post-quantum-tls)
49. [RFC 10024: Hybrid ML-KEM TLS 1.3 Standard Finalized](https://postquantum.com/security-pqc/rfc-10024-hybrid-mlkem-tls/)
50. [Rfc-editor](https://www.rfc-editor.org/rfc/rfc10024.txt)
51. [Post-Quantum Encryption Worldwide](https://radar.cloudflare.com/post-quantum)
52. [CDN security](https://vercel.com/docs/cdn-security)
53. [X25519MLKEM768: Enable Hybrid Post-Quantum TLS](https://www.lattices.io/dev/hybrid-tls)
54. [Post-Quantum Encryption Stats 2026: 71% of Human Traffic - TechnologyChecker.io](https://technologychecker.io/blog/post-quantum-encryption-statistics)
55. [Bringing more transparency to post-quantum usage, encrypted messaging, and routing security](https://blog.cloudflare.com/radar-origin-pq-key-transparency-aspa/)
56. [Post-Quantum Encryption from AS202626](https://radar.cloudflare.com/post-quantum/as202626)
57. [Harvest Now, Decrypt Later: Post-Quantum TLS on AWS](https://builder.aws.com/content/3JmTbXMPIkzHPm7ztvE9LV81s1r/harvest-now-decrypt-later-post-quantum-tls-on-aws)
58. [Post-quantum TLS on Kubernetes, Nginx and cloud LBs - Capy](https://capy.ai/resources/post-quantum-kubernetes-nginx-and-cloud-load-balancers)
59. [Chrome Quantum-Resistant Roots: Public vs Enterprise PKI](https://safecipher.co.uk/chrome-quantum-resistant-root-programme-public-enterprise-pki/)
60. [Chrome Quantum-resistant Root Program - Testing Instructions](https://googlechrome.github.io/chromerootprogram/cqrp/testing/)
61. [Post-Quantum Certificates for Public TLS Are Three Proposals That Disagree - Merkle Tree Certificates, Pure ML-DSA Chains, Composite Signatures, and Where AWS Fits](https://hidekazu-konishi.com/entry/post_quantum_certificates_for_public_tls.html)
62. [fix(ca): pin the CA TLS key exchange groups to X25519 on OpenSSL 3.5+ by blka · Pull Request #1618 · Hyundai-Kia-Connect/hyundai\_kia\_connect\_api · GitHub](https://github.com/Hyundai-Kia-Connect/hyundai_kia_connect_api/pull/1618)
63. [ssl\_ecdh\_curve and Post-Quantum Key Exchange in NGINX](https://gixy.getpagespeed.com/checks/ssl-ecdh-curve/)
64. [Nginx post-quantum TLS: how to enable X25519MLKEM768](https://secria.me/blog/how-to-enable-post-quantum-tls-nginx/)
65. [Post Quantum Support in the upcoming 26.04 LTS - Foundations - Ubuntu Discourse](https://discourse.ubuntu.com/t/post-quantum-support-in-the-upcoming-26-04-lts/76840)
66. [Enable X25519MLKEM768 on nginx · postquantum.report](https://postquantum.report/guides/nginx)
67. [Hybrid Post-Quantum TLS in Practice: Enabling X25519MLKEM768 on Nginx Today - DEV Community](https://dev.to/eme_gug_0821b41b948be6516/hybrid-post-quantum-tls-in-practice-enabling-x25519mlkem768-on-nginx-today-2p6m)
68. [NGINX TLS 1.3 Hardening: A+ SSL Configuration Guide \[2026\]](https://www.getpagespeed.com/server-setup/nginx/nginx-tls-1-3-hardening)
69. [Post-Quantum Encryption and Key Transparency on Cloudflare Radar · Changelog](https://developers.cloudflare.com/changelog/post/2026-02-27-radar-pq-key-transparency/)
70. [ssl — TLS/SSL wrapper for socket objects — Python 3.15.2 documentation](https://docs.python.org/3/library/ssl.html)
71. [Download Python](https://www.python.org/downloads/)
72. [What’s new in Python 3.15 — Python 3.15.2 documentation](https://docs.python.org/3/whatsnew/3.15.html)
73. [Ssl - Python Big-O: Time & Space Complexity](https://pythoncomplexity.com/stdlib/ssl/)
74. [Githubusercontent](https://raw.githubusercontent.com/python/cpython/v3.15.0rc1/Doc/whatsnew/3.15.rst)
75. [\[3.13\] gh-158010: Update OpenSSL in binaries and CI from 3.0 to 3.5 by zware · Pull Request #158015 · python/cpython · GitHub](https://github.com/python/cpython/pull/158015)
76. [Enable specification of multiple curves(/groups) for TLS · Issue #109945 · python/cpython · GitHub](https://github.com/python/cpython/issues/109945)
77. [ssl.c](https://edoc.nsib.gov.ng/app/Python-3.12.8/Modules/_ssl.c)
78. [Python SSL/TLS certificates - inspect, create, and use certificates in Python](https://zetcode.com/python/implement-ssl-certificate/)
79. [connect() fails on FIPS-enabled Splunk 10.4.x: unguarded ctx.set\_groups() raises ssl.SSLError (\_ssl.c:4981) before any connection is attempted · Issue #835 · splunk/splunk-sdk-python · GitHub](https://github.com/splunk/splunk-sdk-python/issues/835)
80. [Advanced Client Usage — aiohttp 3.14.5 documentation](https://docs.aiohttp.org/en/stable/client_advanced.html)
81. [Client Reference — aiohttp 3.14.5 documentation](https://docs.aiohttp.org/en/stable/client_reference.html)
82. [Advanced Client Usage — aiohttp 4.0.0a2.dev0 documentation](https://docs.aiohttp.org/en/latest/client_advanced.html)
83. [Shipping post-quantum cryptography to Python - The Trail of Bits Blog](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/)
84. [cryptography/CHANGELOG.rst at main · pyca/cryptography · GitHub](https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst)
85. [\[Cryptography-dev\] PyCA cryptography 51.0.0 released](http://www.mail-archive.com/cryptography-dev@python.org/msg00935.html)
86. [\[Cryptography-dev\] PyCA cryptography 48.0.0 released](http://www.mail-archive.com/cryptography-dev@python.org/msg00921.html)
87. [AWS post-quantum cryptography migration plan](https://aws.amazon.com/blogs/security/aws-post-quantum-cryptography-migration-plan/)
88. [HQC (Hamming Quasi-Cyclic): standard, dates, parameters, and audit checklist](https://pqaudit.org/algorithms/hqc/)
89. [\[#700\] Fix scanning servers that only accept post-quantum groups by t0kubetsu · Pull Request #737 · nabla-c0d3/sslyze · GitHub](https://github.com/nabla-c0d3/sslyze/pull/737)
90. [A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange](https://arxiv.org/pdf/2612.05462)
91. [NIST Announces HQC as Fifth Standardized Post Quantum Algorithm - SecurityWeek](https://www.securityweek.com/nist-announces-hqc-as-fifth-standardized-post-quantum-algorithm/)
92. [OpenSSH Warns Hackers Could Decrypt Today's SSH Traffic Using Future Quantum Computers](https://cybersecuritynews.com/openssh-post-quantum-cryptography/)
93. [Fix the SSH post-quantum key exchange warning · SSD Nodes](https://www.ssdnodes.com/learn/ssh-not-using-post-quantum-kex-warning)
94. [Post-quantum SSH: OpenSSH mlkem768x25519-sha256 how-to](https://pqcstatus.com/articles/post-quantum-ssh-openssh-mlkem768x25519/)
95. [What's New in Security for Ubuntu 26.04](https://mondoo.com/blog/whats-new-in-ubuntu-2604-security)
96. [SSH Post-Quantum Warning: What It Means and How to Fix It](https://quantumwebinnovations.com/ssh-post-quantum-warning/)
97. [Post-quantum JWT signing: ML-DSA is here](https://axel.dev/blog/post-quantum-jwt-signing/)
98. [RFC 9964 - ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)](https://rfcinfo.com/rfc-9964/)
99. [draft-ietf-jose-pq-composite-sigs-07 - PQ/T Hybrid Composite Signatures for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
100. [Tutorial: Enable Quantum-Resistant Encryption in Access Server with Post-Quantum Cryptography (PQC)](https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/)
101. [They Will See Johnny's Message: A Measurement Study of Post-Quantum Cryptography Across Email Delivery Paths](https://arxiv.org/pdf/2610.36145)
102. [Recommendations for Post-Quantum TLS Migration](https://www.digicert.com/articles/pqc/recommendations-for-post-quantum-tls-migration)
103. [The State of Post-Quantum Cryptography in 2026 - QNSQY Blog](https://quantumsequrity.com/blog/pqc-state-2026)
104. [NIST FIPS 206 Falcon FN-DSA: Status & Blockchain Impact 2026](https://qubitchain.io/blog/nist-fips-206-falcon-fn-dsa-status-2026-blockchain)
105. [ML-KEM vs HQC: NIST's Backup and the 4x Compute Claim \[2026\]](https://shattered.io/ml-kem-vs-hqc-2026/)
106. [Is your domain using post-quantum encryption? Now you can see for yourself](https://blog.cloudflare.com/post-quantum-visibility/)

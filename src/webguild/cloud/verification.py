"""Proving a customer owns a site, before deep checks are allowed.

Two methods, either is enough:
- DNS:  a TXT record at  _webguild-verify.<host>  containing  webguild-verification=<token>
        (a separate name, so it works even when the host itself is a CNAME)
- File: https://<host>/.well-known/webguild-verification.txt containing the token
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from webguild.cloud.models import Site
from webguild.scanner.network import Network

TXT_PREFIX = "webguild-verification="
FILE_PATH = "/.well-known/webguild-verification.txt"


def dns_name(host: str) -> str:
    return f"_webguild-verify.{host}"


def txt_value(token: str) -> str:
    return f"{TXT_PREFIX}{token}"


def file_url(site: Site) -> str:
    return f"https://{site.host}{FILE_PATH}"


@dataclass
class VerifyResult:
    ok: bool
    method: str | None
    message: str


async def verify_site(net: Network, site: Site) -> VerifyResult:
    records = await net.txt(dns_name(site.host))
    if records and any(r.strip() == txt_value(site.verify_token) for r in records):
        return VerifyResult(True, "dns", "Verified with the DNS record.")

    r = await net.fetch(file_url(site), follow=True, max_bytes=4096)
    same_host = urlsplit(r.final_url).hostname == site.host
    if r.ok and r.status == 200 and same_host and site.verify_token in r.text:
        return VerifyResult(True, "file", "Verified with the file.")

    reasons = []
    reasons.append("DNS record not found" if not records else "DNS record has a different value")
    if not r.ok:
        reasons.append(f"file could not be fetched ({r.error_kind})")
    elif r.status != 200:
        reasons.append(f"file returned HTTP {r.status}")
    elif not same_host:
        reasons.append("file redirected to another host")
    else:
        reasons.append("file does not contain the token")
    return VerifyResult(False, None, "Not verified yet: " + "; ".join(reasons) + ".")

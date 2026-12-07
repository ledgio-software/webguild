"""Forgotten subdomains that someone else can take over.

A subdomain (shop.example.com) often points with CNAME at a hosting service (GitHub Pages,
Heroku, Azure, S3, Shopify, ...). When the service account is closed but the DNS record
stays, anyone can sign up there, claim the name, and serve pages, steal cookies or send
phishing from the company's own domain.

Subdomains come from public certificate logs. For every site we look the records up in
DNS (passive): a CNAME to a name that no longer exists is dangling, and one under a domain
nobody owns any more is the worst case, since anyone can register it. For verified sites
(deep) we also load each pointed subdomain once and look for the service's "no such site"
page.
"""

from __future__ import annotations

import asyncio

from webguild.core.models import Severity
from webguild.scanner.checks.dns import registrable_domain
from webguild.scanner.checks.intel import _domain
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

LOOKUPS_AT_ONCE = 20
PAGE_BYTES = 50_000

# Services where a dangling record can be claimed, as (name, CNAME endings, page text).
# Page text empty: only a target that doesn't exist (NXDOMAIN) shows it. From the public
# "can I take over XYZ" research; services that verify domain ownership are left out.
SERVICES: list[tuple[str, tuple[str, ...], str]] = [
    ("GitHub Pages", ("github.io",), "There isn't a GitHub Pages site here"),
    ("Heroku", ("herokuapp.com", "herokudns.com"), "No such app"),
    ("Amazon S3", ("s3.amazonaws.com", "s3-website"), "NoSuchBucket"),
    ("AWS Elastic Beanstalk", ("elasticbeanstalk.com",), ""),
    ("Azure", ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
               "trafficmanager.net", "blob.core.windows.net", "azureedge.net",
               "azure-api.net", "azurecontainer.io", "azurefd.net"), ""),
    ("Shopify", ("myshopify.com",), "Sorry, this shop is currently unavailable"),
    ("Fastly", ("fastly.net",), "Fastly error: unknown domain"),
    ("Netlify", ("netlify.app", "netlify.com"), "Not Found - Request ID"),
    ("Pantheon", ("pantheonsite.io",), "The gods are wise, but do not know of the site"),
    ("Surge", ("surge.sh",), "project not found"),
    ("Tumblr", ("domains.tumblr.com",), "Whatever you were looking for doesn't currently exist"),
    ("Ghost", ("ghost.io",), "Domain error"),
    ("Help Scout", ("helpscoutdocs.com",), "No settings were found for this company"),
    ("Readme.io", ("readme.io",), "Project doesnt exist... yet!"),
    ("Bitbucket", ("bitbucket.io",), "Repository not found"),
    ("Webflow", ("proxy.webflow.com", "proxy-ssl.webflow.com"),
     "The page you are looking for doesn't exist or has been moved"),
    ("Strikingly", ("s.strikinglydns.com",), "page not found"),
    ("UserVoice", ("uservoice.com",), "This UserVoice subdomain is currently available"),
    ("Agile CRM", ("agilecrm.com",), "Sorry, this page is no longer available"),
    ("Wordpress.com", ("wordpress.com",), "Do you want to register"),
]


def service_for(target: str) -> tuple[str, str] | None:
    for name, endings, text in SERVICES:
        if any(target == e or target.endswith("." + e) or e in target for e in endings):
            return name, text
    return None


@check("subdomain-takeover", ids=("INT-6",),
       description="No subdomains pointing at services or names that no longer exist")
async def subdomain_takeover(ctx: ScanContext) -> None:
    domain = _domain(ctx)
    names = await ctx.subdomains(domain)
    if names is None:
        raise CheckSkipped("the certificate logs did not answer")
    names = [n for n in names if n != ctx.host] + ([ctx.host] if ctx.host != domain else [])
    limit = asyncio.Semaphore(LOOKUPS_AT_ONCE)

    async def look(name: str) -> tuple[str, tuple[str | None, bool] | None]:
        async with limit:
            return name, await ctx.cname_status(name)

    pointed = [(n, s) for n, s in await asyncio.gather(*(look(n) for n in names))
               if s is not None and s[0]]
    ctx.facts["subdomains"] = len(names)
    for name, (target, exists) in pointed:
        assert target is not None
        service = service_for(target)
        if not exists:
            owner = registrable_domain(target)
            free = None
            if owner and not owner[1]:
                status = await ctx.domain_status(owner[0])
                free = status is not None and not status[0]
            if free:
                ctx.add("INT-6", Severity.CRITICAL,
                        f"{name} points to {target}, under {owner[0]}, a domain nobody owns: "
                        f"anyone can register {owner[0]} and put their own pages on {name}.",
                        subdomain=name, target=target, unregistered=owner[0])
            elif service:
                ctx.add("INT-6", Severity.HIGH,
                        f"{name} points to {target} on {service[0]}, which no longer exists: "
                        f"anyone with a {service[0]} account may be able to claim it.",
                        subdomain=name, target=target, service=service[0])
            else:
                ctx.add("INT-6", Severity.MEDIUM,
                        f"{name} points to {target}, which no longer exists (a dangling "
                        "record). Remove it, or point it somewhere that's yours.",
                        subdomain=name, target=target)
            continue
        if service and service[1] and ctx.deep:
            page = await ctx.fetch(f"https://{name}/", max_bytes=PAGE_BYTES)
            if page.error and page.status is None:
                page = await ctx.fetch(f"http://{name}/", max_bytes=PAGE_BYTES)
            if service[1].lower() in page.body.decode("utf-8", "replace").lower():
                ctx.add("INT-6", Severity.HIGH,
                        f"{name} points to {service[0]} ({target}), which says there's no "
                        f"site there: anyone with a {service[0]} account may be able to "
                        "claim it.",
                        subdomain=name, target=target, service=service[0])

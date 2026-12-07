"""Per-site scan context: shared, cached access to the site for all checks."""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from webguild.core.catalog import issue
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import Finding, Severity
from webguild.scanner.network import Fetch, Network, TlsInfo
from webguild.scanner.pqtls import PqAnswer

# Each check runs in its own asyncio task with its own findings list.
_findings: ContextVar[list[Finding]] = ContextVar("webguild_findings")


class ScanContext:
    def __init__(self, site: SiteConfig, settings: ScannerConfig, net: Network, *, deep: bool):
        self.site = site
        self.settings = settings
        self.net = net
        self.deep = deep
        parts = urlsplit(site.url)
        self.scheme = parts.scheme
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        self._cache: dict[tuple[Any, ...], asyncio.Task[Any]] = {}
        self._limiter = asyncio.Semaphore(settings.per_site_requests)
        self.facts: dict[str, Any] = {}  # observations returned with the report

    # ------------------------------------------------------------------ findings

    def add(self, check_id: str, severity: Severity, detail: str, **evidence: Any) -> None:
        text = issue(check_id)
        _findings.get().append(
            Finding(
                site=self.site.name,
                check_id=check_id,
                severity=severity,
                title=text.title,
                detail=detail,
                why=text.why,
                fix=text.fix,
                evidence=evidence,
            )
        )

    # ------------------------------------------------------------------ cached access

    def _cached(self, key: tuple[Any, ...], factory: Any) -> asyncio.Task[Any]:
        task = self._cache.get(key)
        if task is None:
            task = asyncio.ensure_future(factory())
            self._cache[key] = task
        return task

    async def fetch(
        self,
        url: str,
        *,
        follow: bool = True,
        max_bytes: int | None = None,
        headers: dict[str, str] | None = None,
        fresh: bool = False,
    ) -> Fetch:
        async def run() -> Fetch:
            async with self._limiter:
                return await self.net.fetch(
                    url, follow=follow, max_bytes=max_bytes, headers=headers
                )

        if fresh:
            return await run()
        key = ("fetch", url, follow, max_bytes, tuple(sorted((headers or {}).items())))
        return await self._cached(key, run)

    async def main(self) -> Fetch:
        """The site's configured URL, following redirects."""
        return await self.fetch(self.site.url)

    def url_for(self, path: str) -> str:
        return urljoin(self.origin + "/", path.lstrip("/"))

    async def path(self, path: str, *, follow: bool = False, max_bytes: int = 65_536) -> Fetch:
        return await self.fetch(self.url_for(path), follow=follow, max_bytes=max_bytes)

    async def tls(self) -> TlsInfo:
        async def run() -> TlsInfo:
            return await self.net.tls_probe(self.host, self.port)

        return await self._cached(("tls", self.host, self.port), run)

    async def pq(self) -> PqAnswer:
        async def run() -> PqAnswer:
            return await self.net.pq_probe(self.host, self.port)

        return await self._cached(("pq", self.host, self.port), run)

    async def txt(self, name: str) -> list[str] | None:
        async def run() -> list[str] | None:
            return await self.net.txt(name)

        return await self._cached(("txt", name), run)

    async def open_ports(self, ports: list[int]) -> dict[str, list[int]] | None:
        async def run() -> dict[str, list[int]] | None:
            return await self.net.open_ports(self.host, ports)

        return await self._cached(("ports", self.host, tuple(ports)), run)

    async def domain_status(self, name: str) -> tuple[bool, bool] | None:
        async def run() -> tuple[bool, bool] | None:
            return await self.net.domain_status(name)

        return await self._cached(("domain", name), run)

    async def subdomains(self, domain: str) -> list[str] | None:
        async def run() -> list[str] | None:
            return await self.net.subdomains(domain)

        return await self._cached(("subdomains", domain), run)

    async def cname_status(self, name: str) -> tuple[str | None, bool] | None:
        async def run() -> tuple[str | None, bool] | None:
            return await self.net.cname_status(name)

        return await self._cached(("cname", name), run)

    async def records(self, name: str, rtype: str) -> list[str] | None:
        async def run() -> list[str] | None:
            return await self.net.records(name, rtype)

        return await self._cached(("dns", name, rtype), run)

    async def close(self) -> None:
        for task in self._cache.values():
            task.cancel()

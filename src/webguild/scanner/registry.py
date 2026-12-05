"""Check registry: every check registers itself with the @check decorator."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webguild.scanner.context import ScanContext

CheckFunc = Callable[["ScanContext"], Awaitable[None]]


class CheckSkipped(Exception):
    """Raised by a check that does not apply to this site."""


@dataclass(frozen=True)
class CheckSpec:
    name: str
    ids: tuple[str, ...]
    func: CheckFunc
    deep: bool
    description: str


REGISTRY: dict[str, CheckSpec] = {}


def check(
    name: str, *, ids: tuple[str, ...], deep: bool = False, description: str = ""
) -> Callable[[CheckFunc], CheckFunc]:
    """Register a check.

    deep=True marks checks that request non-public paths or third-party APIs. They only run
    on sites the owner has marked as their own.
    """

    def decorator(func: CheckFunc) -> CheckFunc:
        if name in REGISTRY:
            raise ValueError(f"check {name!r} registered twice")
        REGISTRY[name] = CheckSpec(name, ids, func, deep, description or (func.__doc__ or ""))
        return func

    return decorator


def all_checks() -> list[CheckSpec]:
    import webguild.scanner.checks  # noqa: F401  (registers every check)

    return list(REGISTRY.values())

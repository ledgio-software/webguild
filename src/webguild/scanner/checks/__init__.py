"""Importing this package registers every check."""

from webguild.scanner.checks import (  # noqa: F401
    availability,
    cookies,
    dns,
    exposure,
    headers,
    intel,
    ports,
    securitytxt,
    supabase,
    takeover,
    tls,
)

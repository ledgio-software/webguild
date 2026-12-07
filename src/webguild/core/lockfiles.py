"""Read an application's dependency files into (ecosystem, name, version) lists.

Used by the developer API's dependency check. Lock files are best: they pin every package,
direct and indirect. A requirements.txt only counts lines pinned with ``==``. Ecosystem
names are OSV.dev's. Nothing here runs or imports the files: they are parsed as text,
JSON or TOML.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

PYPI, NPM, CRATES, PACKAGIST, RUBYGEMS, GO = (
    "PyPI", "npm", "crates.io", "Packagist", "RubyGems", "Go")
ECOSYSTEMS = (PYPI, NPM, CRATES, PACKAGIST, RUBYGEMS, GO)
MAX_NAME = 200  # longer names or versions are skipped


class LockfileError(ValueError):
    """The file could not be read (bad JSON or TOML, or not the format its name says)."""


@dataclass(frozen=True, order=True)
class Dependency:
    ecosystem: str
    name: str
    version: str


@dataclass
class Parsed:
    ecosystem: str
    packages: list[Dependency] = field(default_factory=list)
    skipped: int = 0  # entries without an exact version (requirements.txt ranges, say)


def pypi_name(name: str) -> str:
    """PyPI's normal form (PEP 503): "Django_REST.framework" -> "django-rest-framework"."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------------------------------------------------------ Python

_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;#,]+)\s*$")


def requirements_txt(text: str) -> Parsed:
    out = Parsed(PYPI)
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:", "file:")):
            continue
        line = line.split(" \\", 1)[0].strip()  # "pkg==1.0 \" before --hash lines
        match = _REQ.match(line)
        if match and "*" not in match.group(2):
            out.packages.append(Dependency(PYPI, pypi_name(match.group(1)), match.group(2)))
        else:
            out.skipped += 1
    return out


def pipfile_lock(text: str) -> Parsed:
    data = _json(text)
    out = Parsed(PYPI)
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            version = str((info or {}).get("version", ""))
            if version.startswith("=="):
                out.packages.append(Dependency(PYPI, pypi_name(name), version[2:]))
            else:
                out.skipped += 1
    return out


def _toml_packages(text: str, ecosystem: str, *, local: Callable[[dict[str, Any]], bool],
                   rename: Callable[[str], str] = str) -> Parsed:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError(f"not valid TOML: {exc}") from None
    out = Parsed(ecosystem)
    for pkg in data.get("package") or []:
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version or local(pkg):
            out.skipped += not (name and version)
            continue
        out.packages.append(Dependency(ecosystem, rename(str(name)), str(version)))
    return out


def poetry_lock(text: str) -> Parsed:
    return _toml_packages(text, PYPI, rename=pypi_name, local=lambda p: (
        (p.get("source") or {}).get("type") in ("directory", "file", "git", "url")))


def uv_lock(text: str) -> Parsed:
    # The project itself and path dependencies have an editable, virtual or path source.
    return _toml_packages(text, PYPI, rename=pypi_name, local=lambda p: bool(
        {"editable", "virtual", "path", "directory", "git"} & set(p.get("source") or {})))


# ------------------------------------------------------------------------------ JavaScript


def package_lock(text: str) -> Parsed:
    data = _json(text)
    out = Parsed(NPM)
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue  # "" is the project itself; links are workspace folders
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            if info.get("version") and "node_modules/" in path:
                out.packages.append(Dependency(NPM, name, str(info["version"])))
        return out

    def walk(deps: dict[str, Any]) -> None:  # lockfileVersion 1
        for name, info in deps.items():
            if isinstance(info, dict):
                version = str(info.get("version", ""))
                if re.match(r"^\d", version):
                    out.packages.append(Dependency(NPM, name, version))
                else:
                    out.skipped += 1
                walk(info.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return out


_YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def yarn_lock(text: str) -> Parsed:
    """Yarn 1 ("version \"1.2.3\"") and Yarn 2+ ("version: 1.2.3") lock files."""
    out = Parsed(NPM)
    name = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            spec = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            at = spec.rfind("@")
            name = spec[:at] if at > 0 else None
            if spec.endswith(("@workspace:.", "@workspace:*")) or "@workspace:" in spec:
                name = None
            continue
        match = _YARN_VERSION.match(line)
        if match and name:
            out.packages.append(Dependency(NPM, name, match.group(1)))
            name = None
    return out


# ------------------------------------------------------------------------------ others


def cargo_lock(text: str) -> Parsed:
    # Crates from crates.io have a "source"; the project's own crates don't.
    return _toml_packages(text, CRATES, local=lambda p: not str(
        p.get("source", "")).startswith("registry+"))


def composer_lock(text: str) -> Parsed:
    data = _json(text)
    out = Parsed(PACKAGIST)
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            name, version = pkg.get("name"), str(pkg.get("version", ""))
            if name and re.match(r"^v?\d", version):
                out.packages.append(Dependency(PACKAGIST, name, version.removeprefix("v")))
            else:
                out.skipped += 1
    return out


_GEM = re.compile(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$")


def gemfile_lock(text: str) -> Parsed:
    out = Parsed(RUBYGEMS)
    in_gems = False
    for line in text.splitlines():
        if not line.startswith(" "):
            in_gems = line.strip() == "GEM"
            continue
        match = _GEM.match(line) if in_gems else None
        if match:
            version = re.sub(r"-(x86|x64|arm|aarch|universal|java|mingw|darwin|linux).*$", "",
                             match.group(2))
            out.packages.append(Dependency(RUBYGEMS, match.group(1), version))
    return out


_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_~/]+\.[a-z]+/\S+)\s+(v\d\S*)")


def go_mod(text: str) -> Parsed:
    out = Parsed(GO)
    for line in text.splitlines():
        line = line.split("//", 1)[0]
        match = _GO_REQUIRE.match(line)
        if match and not line.strip().startswith(("module", "replace", "exclude", "retract")):
            # OSV.dev's Go versions have no leading "v" ("1.2.3", not "v1.2.3").
            out.packages.append(Dependency(GO, match.group(1), match.group(2)[1:]))
    return out


# ------------------------------------------------------------------------------ dispatch

READERS: dict[str, Callable[[str], Parsed]] = {
    "requirements.txt": requirements_txt,
    "pipfile.lock": pipfile_lock,
    "poetry.lock": poetry_lock,
    "uv.lock": uv_lock,
    "package-lock.json": package_lock,
    "npm-shrinkwrap.json": package_lock,
    "yarn.lock": yarn_lock,
    "cargo.lock": cargo_lock,
    "composer.lock": composer_lock,
    "gemfile.lock": gemfile_lock,
    "go.mod": go_mod,
}


def reader_for(filename: str) -> Callable[[str], Parsed] | None:
    """The reader for a file name (the folder doesn't matter). requirements-dev.txt and
    requirements/prod.txt count as requirements files."""
    path = PurePosixPath(filename.replace("\\", "/").lower())
    if path.name in READERS:
        return READERS[path.name]
    if path.suffix == ".txt" and (path.name.startswith("requirements")
                                  or path.parent.name == "requirements"):
        return requirements_txt
    return None


def parse(filename: str, text: str) -> Parsed:
    reader = reader_for(filename)
    if reader is None:
        raise LockfileError(f"don't know how to read {filename!r}")
    parsed = reader(text)
    fits = {d for d in parsed.packages if len(d.name) <= MAX_NAME and len(d.version) <= MAX_NAME}
    parsed.skipped += len(set(parsed.packages) - fits)
    parsed.packages = sorted(fits)
    return parsed


def _json(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise LockfileError(f"not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise LockfileError("not a lock file")
    return data

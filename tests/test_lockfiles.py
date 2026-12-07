"""Reading dependency files into (ecosystem, name, version)."""

from __future__ import annotations

import json

import pytest

from webguild.core import lockfiles
from webguild.core.lockfiles import Dependency, LockfileError, parse


def names(parsed: lockfiles.Parsed) -> list[tuple[str, str]]:
    return [(d.name, d.version) for d in parsed.packages]


def test_requirements_txt() -> None:
    text = r"""
# comment
Django==4.2.1
requests[socks] == 2.31.0 ; python_version >= "3.8"
flask>=2.0
-r other.txt
git+https://github.com/x/y.git
urllib3===1.26.5  # pinned
cryptography==41.0.0 \
    --hash=sha256:abc
numpy==1.*
"""
    parsed = parse("requirements-dev.txt", text)
    assert parsed.ecosystem == "PyPI"
    assert names(parsed) == [("cryptography", "41.0.0"), ("django", "4.2.1"),
                             ("requests", "2.31.0"), ("urllib3", "1.26.5")]
    assert parsed.skipped == 2  # flask>= and numpy==1.* (options like --hash are not packages)


def test_python_lock_files() -> None:
    pipfile = json.dumps({"default": {"Jinja2": {"version": "==3.1.2"}},
                          "develop": {"pytest": {"version": "==7.4.0"}, "x": {"git": "..."}}})
    assert names(parse("Pipfile.lock", pipfile)) == [("jinja2", "3.1.2"), ("pytest", "7.4.0")]
    poetry = """
[[package]]
name = "PyYAML"
version = "6.0"

[[package]]
name = "mylib"
version = "0.1.0"
[package.source]
type = "directory"
url = "../mylib"
"""
    assert names(parse("poetry.lock", poetry)) == [("pyyaml", "6.0")]
    uv = """
version = 1
[[package]]
name = "myapp"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "anyio"
version = "4.2.0"
source = { registry = "https://pypi.org/simple" }
"""
    assert names(parse("uv.lock", uv)) == [("anyio", "4.2.0")]


def test_package_lock_v3_and_v1() -> None:
    v3 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.20"},
        "node_modules/@babel/core": {"version": "7.22.0"},
        "node_modules/a/node_modules/lodash": {"version": "3.10.1"},
        "packages/ui": {"version": "0.0.1"},
        "node_modules/ui": {"link": True, "resolved": "packages/ui"},
    }})
    assert names(parse("frontend/package-lock.json", v3)) == [
        ("@babel/core", "7.22.0"), ("lodash", "3.10.1"), ("lodash", "4.17.20")]
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "minimist": {"version": "0.0.8", "dependencies": {"x": {"version": "1.0.0"}}},
        "local": {"version": "file:../local"}}})
    parsed = parse("package-lock.json", v1)
    assert names(parsed) == [("minimist", "0.0.8"), ("x", "1.0.0")] and parsed.skipped == 1


def test_yarn_classic_and_berry() -> None:
    classic = '''# yarn lockfile v1

"@types/node@^18.0.0", "@types/node@^18.1.0":
  version "18.16.0"
  resolved "https://registry.yarnpkg.com/..."

lodash@^4.17.0:
  version "4.17.21"
'''
    assert names(parse("yarn.lock", classic)) == [("@types/node", "18.16.0"),
                                                   ("lodash", "4.17.21")]
    berry = '''__metadata:
  version: 6

"app@workspace:.":
  version: 0.0.0-use.local

"axios@npm:^1.4.0":
  version: 1.4.0
  resolution: "axios@npm:1.4.0"
'''
    assert names(parse("yarn.lock", berry)) == [("axios", "1.4.0")]


def test_other_ecosystems() -> None:
    cargo = '''
[[package]]
name = "myapp"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.160"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''
    assert names(parse("Cargo.lock", cargo)) == [("serde", "1.0.160")]
    composer = json.dumps({"packages": [{"name": "guzzlehttp/guzzle", "version": "v7.5.0"}],
                           "packages-dev": [{"name": "x/y", "version": "dev-main"}]})
    parsed = parse("composer.lock", composer)
    assert names(parsed) == [("guzzlehttp/guzzle", "7.5.0")] and parsed.skipped == 1
    gemfile = '''GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.0-x86_64-linux)
      racc (~> 1.4)
    rails (7.0.4)

PLATFORMS
  x86_64-linux
'''
    assert names(parse("Gemfile.lock", gemfile)) == [("nokogiri", "1.15.0"), ("rails", "7.0.4")]
    gomod = '''module example.com/app

go 1.21

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.10.0 // indirect
)
require github.com/pkg/errors v0.9.1
replace github.com/a/b => ../b
'''
    assert names(parse("go.mod", gomod)) == [("github.com/gin-gonic/gin", "1.9.0"),
                                             ("github.com/pkg/errors", "0.9.1"),
                                             ("golang.org/x/net", "0.10.0")]


def test_errors_unknown_files_and_dedupe() -> None:
    with pytest.raises(LockfileError):
        parse("package-lock.json", "{not json")
    with pytest.raises(LockfileError):
        parse("poetry.lock", "[[[")
    with pytest.raises(LockfileError):
        parse("package.json", "{}")  # ranges, not versions: use the lock file
    assert lockfiles.reader_for("requirements/prod.txt") is lockfiles.requirements_txt
    assert lockfiles.reader_for("notes.txt") is None
    parsed = parse("requirements.txt", "a==1\nA==1\n" + "b" * 300 + "==1\n")
    assert parsed.packages == [Dependency("PyPI", "a", "1")] and parsed.skipped == 1

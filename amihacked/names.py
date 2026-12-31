"""Package names, versions and download addresses, the way each ecosystem compares them."""

import re
from typing import NamedTuple, Optional, Tuple
from urllib.parse import unquote, urlsplit

ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "PyPI",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "crates": "crates.io",
    "go": "Go",
    "packagist": "Packagist",
}

# Anyone can publish to these. A copy from anywhere else may be a company's own package.
PUBLIC_HOSTS = {
    "registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "registry.npm.taobao.org",
    "npm.jsr.io", "files.pythonhosted.org", "pypi.org", "pypi.python.org", "rubygems.org",
    "static.crates.io", "crates.io", "index.crates.io", "api.nuget.org", "www.nuget.org",
    "proxy.golang.org", "repo.packagist.org", "api.github.com",
}


def clean_name(eco: str, name: str) -> str:
    """One spelling per package, so 'Zope.Interface' and 'zope-interface' match."""
    name = name.strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "crates":
        return name.replace("_", "-").lower()
    if eco in ("nuget", "packagist"):
        return name.lower()
    return name


def clean_version(eco: str, version: str) -> str:
    v = version.strip()
    if eco == "pypi":
        v = v.lower().lstrip("v").split("+", 1)[0]
        v = re.sub(r"[-_.]?(alpha|beta|rc|a|b|c)[-_.]?(\d*)", _pre, v)
        m = re.match(r"[\d.]*\d", v)
        release = m.group() if m else ""
        short = release
        while short.endswith(".0"):
            short = short[:-2]
        return short + v[len(release):]
    if eco == "go":
        return v if v.startswith("v") else "v" + v
    if v[:1] in "vV=" and v[1:2].isdigit():
        v = v[1:]
    return v.split("+", 1)[0] if eco in ("npm", "nuget", "crates") else v


def _pre(m) -> str:
    kind = {"alpha": "a", "beta": "b", "c": "rc"}.get(m.group(1), m.group(1))
    return kind + (m.group(2) or "0")


# ------------------------------------------------------------------ comparing versions

def _key(version: str) -> Tuple:
    """Sort key close to semver: numbers first, and a pre-release sorts before its release."""
    main, _, pre = version.lstrip("vV=").split("+", 1)[0].partition("-")
    nums = []
    for part in main.split("."):
        m = re.match(r"\d+", part)
        nums.append(int(m.group()) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    if not pre:
        return (tuple(nums), 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.-]", pre))
    return (tuple(nums), 0, ids)


_RANGE = re.compile(r"^(?:>=(?P<lo>[^<>=]+))?(?:(?P<op><=|<)(?P<hi>[^<>=]+))?$")


def in_range(version: str, token: str) -> bool:
    """token is '>=1.2.3', '<2.0.0', '>=1.2.3<2.0.0' or '>=1.2.3<=1.3.0'."""
    m = _RANGE.match(token)
    if not m or not (m.group("lo") or m.group("hi")):
        return False
    v = _key(version)
    if m.group("lo") and v < _key(m.group("lo")):
        return False
    if m.group("hi"):
        hi = _key(m.group("hi"))
        if v > hi or (m.group("op") == "<" and v == hi):
            return False
    return True


class Match(NamedTuple):
    exact: bool       # this very version is named
    whole: bool       # every version of the package is bad


def matches(eco: str, version: str, spec: str) -> Optional[Match]:
    """Does this version fall under a list entry such as '*', '1.2.3 1.2.4' or '>=9.9.9'?"""
    if version.startswith("0.0.1-security"):
        return None  # npm's own harmless placeholder for a package it took down
    v = clean_version(eco, version)
    whole = False
    ranged = False
    for token in spec.split(" "):
        if token == "*":
            whole = True
        elif token[:1] in "<>":
            ranged = ranged or in_range(v, token)
        elif clean_version(eco, token) == v:
            return Match(True, whole)
    if whole or ranged:
        return Match(False, whole)
    return None


# ------------------------------------------------------------------ download addresses

class Download(NamedTuple):
    name: str
    version: str
    host: str


def from_npm_url(url: str) -> Optional[Download]:
    """https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz -> ('@scope/pkg', '1.2.3', host)"""
    if "/-/" not in url or ".tgz" not in url:
        return None
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    left, _, right = unquote(parts.path).rpartition("/-/")
    segs = [s for s in left.split("/") if s]
    if not segs:
        return None
    name = segs[-1]
    if len(segs) > 1 and segs[-2].startswith("@"):
        name = segs[-2] + "/" + name
    file = right.rsplit("/", 1)[-1]
    if not file.endswith(".tgz"):
        return None
    base = name.rsplit("/", 1)[-1]
    stem = file[:-4]
    if stem.lower().startswith(base.lower() + "-"):
        version = stem[len(base) + 1:]
    else:
        m = re.search(r"-(\d+\.\d+\.\d+.*)$", stem)
        if not m:
            return None
        version = m.group(1)
    return Download(name, version, host) if version[:1].isdigit() else None


_WHEEL = re.compile(r"^(?P<n>[A-Za-z0-9][\w.]*?)-(?P<v>\d[^-]*)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$")
_SDIST = re.compile(r"^(?P<n>[A-Za-z0-9][\w.-]*?)-(?P<v>\d[\w.!+]*?)\.(?:tar\.gz|zip|tar\.bz2|tgz)$")


def from_python_file(filename: str) -> Optional[Tuple[str, str]]:
    """'pymilvus-3.0.6-py3-none-any.whl' -> ('pymilvus', '3.0.6')"""
    m = _WHEEL.match(filename) or _SDIST.match(filename)
    return (m.group("n"), m.group("v")) if m else None


def from_folder(folder: str) -> Optional[Tuple[str, str]]:
    """'pymilvus-3.0.6.dist-info', 'rails-7.0.1' or 'sha-1-0.10.0.crate' -> (name, version)"""
    stem, dot, ending = folder.rpartition(".")
    if dot and ending in ("dist-info", "egg-info", "egg"):
        parts = stem.split("-")  # these escape '-' in the name, so the first one is the divider
        return (parts[0], parts[1]) if len(parts) > 1 and parts[1][:1].isdigit() else None
    if dot and ending in ("gem", "gemspec", "crate"):
        folder = stem
    m = re.match(r"^(?P<n>.+)-(?P<v>\d+\.[0-9A-Za-z._+-]*)$", folder) or re.match(r"^(?P<n>.+?)-(?P<v>\d\w*)$", folder)
    if not m:
        return None
    version = m.group("v")
    if ending in ("gem", "gemspec"):
        version = version.split("-", 1)[0]  # nokogiri-1.15.4-x86_64-linux
    return m.group("n"), version


def from_name_at_version(text: str) -> Optional[Tuple[str, str]]:
    """'axios@1.14.1', '@babel+core@7.0.0_react@18' or '/react-dom@18.0.0(react@18.0.0)'"""
    text = text.lstrip("/")
    at = text.find("@", 1)
    if at <= 0:
        return None
    name = text[:at].replace("+", "/", 1) if text.startswith("@") else text[:at]
    version = re.split(r"[_(]", text[at + 1:], maxsplit=1)[0]
    if version.startswith("npm:"):
        version = version[4:]
    return (name, version) if version[:1].isdigit() else None

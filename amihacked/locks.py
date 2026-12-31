"""Read lockfiles line by line: whole files, and the changed lines in their git history.

Reading lines instead of parsing JSON or YAML keeps this fast on huge files, works on broken
ones, and lets the same code read a diff, where only pieces of the file are visible.
"""

import re
from typing import Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

from .names import from_npm_url


class Found(NamedTuple):
    eco: str
    name: str
    version: str
    host: str = ""


class _Reader:
    """feed() gets one line and says what it completes. 'fresh' is False for unchanged diff lines."""

    def feed(self, line: str, fresh: bool = True) -> Optional[Found]:
        raise NotImplementedError


class NpmLock(_Reader):
    KEY = re.compile(r'^\s*"((?:[^"]*/)?node_modules/[^"]+)":\s*\{')
    ANY_KEY = re.compile(r'^\s*"[^"]*":\s*\{')
    FIELD = re.compile(r'^\s*"(name|version|resolved)":\s*"([^"]*)"')

    def __init__(self):
        self.name = ""

    def feed(self, line, fresh=True):
        m = self.FIELD.match(line)
        if m:
            key, value = m.groups()
            if key == "resolved":
                d = from_npm_url(value) if fresh else None
                return Found("npm", d.name, d.version, d.host) if d else None
            if key == "name":
                if self.name:
                    self.name = value  # an alias: the folder has another name than the package
            elif self.name and fresh and value[:1].isdigit():
                return Found("npm", self.name, value)
            return None
        m = self.KEY.match(line)
        if m:
            self.name = m.group(1).rsplit("node_modules/", 1)[1]
        elif self.ANY_KEY.match(line):
            self.name = ""
        return None


class YarnLock(_Reader):
    HEAD = re.compile(r'^"?(@?[^@"\s]+)@(?:npm:(@?[^@"\s]+)@)?')

    def __init__(self):
        self.name = ""

    def feed(self, line, fresh=True):
        if line[:1] not in " #\r\n" and line:
            m = self.HEAD.match(line)
            here = re.match(r'^"?@?[^@"\s]+@(?:link|file|portal|workspace|patch):', line)  # a folder of the project
            self.name = (m.group(2) or m.group(1)) if m and not here else ""
            return None
        text = line.strip()
        if not fresh or not text:
            return None
        if text.startswith("resolution:"):  # yarn 2 and later
            m = re.match(r'resolution:\s*"(@?[^@"]+)@npm:(\d[^":]*)', text)
            return Found("npm", m.group(1), m.group(2)) if m else None
        if text.startswith('version "') and self.name:  # yarn 1
            v = text[9:].rstrip('"')
            return Found("npm", self.name, v) if v[:1].isdigit() else None
        if text.startswith('resolved "'):
            d = from_npm_url(text[10:].rstrip('"'))
            return Found("npm", d.name, d.version, d.host) if d else None
        return None


class PnpmLock(_Reader):
    NEW = re.compile(r"""^\s{2}['"]?/?(@[^/@\s'"]+/[^@\s'"(]+|[^@\s'"/(:]+)@(\d[^\s'"(:_]*)""")
    OLD = re.compile(r"""^\s{2}['"]?/(@[^/\s]+/[^/\s]+|[^/@\s]+)/(\d[^/:_('"]*)""")

    def __init__(self):
        self.last = None

    def feed(self, line, fresh=True):
        if line.startswith("  ") and line[2:3] != " ":
            m = self.NEW.match(line) or self.OLD.match(line)
            self.last = Found("npm", m.group(1), m.group(2)) if m else None
            return self.last if fresh else None
        if "tarball:" in line and self.last and fresh:
            m = re.search(r"tarball:\s*['\"]?(https?://[^\s'\",}]+)", line)
            if m:
                return self.last._replace(host=_host(m.group(1)))
        return None


class BunLock(_Reader):
    ROW = re.compile(r'^\s*"[^"]+":\s*\[\s*"(@[^/"]+/[^@"]+|[^@"]+)@(\d[^"]*)"(?:\s*,\s*"([^"]*)")?')

    def feed(self, line, fresh=True):
        m = self.ROW.match(line) if fresh else None
        if not m:
            return None
        url = m.group(3) or ""
        return Found("npm", m.group(1), m.group(2), _host(url) if url.startswith("http") else "")


class TomlLock(_Reader):
    """poetry.lock, pdm.lock, uv.lock and Cargo.lock: name, version and maybe source on lines of their own."""
    FIELD = re.compile(r'^(name|version|source)\s*=\s*(.+?)\s*$')

    def __init__(self, eco: str, wait_for_source: bool):
        self.eco, self.wait = eco, wait_for_source
        self.name, self.held, self.held_fresh = "", None, False

    def feed(self, line, fresh=True):
        if line.startswith("[["):
            self.name, self.held = "", None
            return None
        m = self.FIELD.match(line)
        if not m:
            return None
        key, value = m.groups()
        if key == "name":
            self.name, self.held = value.strip('"'), None
        elif key == "version" and self.name:
            f = Found(self.eco, self.name, value.strip('"'))
            if not self.wait:
                return f if fresh else None
            self.held, self.held_fresh = f, fresh
        elif key == "source" and self.held:
            f, was_fresh = self.held, self.held_fresh
            self.held = None
            url = re.search(r"https?://[^\s\"'}#?]+", value)
            if not (was_fresh or fresh) or not url or re.search(r"\b(?:editable|virtual|directory|path)\b", value):
                return None  # the project itself, or a folder next to it
            host = _host(url.group())
            return f._replace(host="" if "crates.io-index" in value else host)
        return None


class PipfileLock(_Reader):
    def __init__(self):
        self.name = ""

    def feed(self, line, fresh=True):
        m = re.match(r'^\s*"([A-Za-z0-9][\w.-]*)":\s*\{', line)
        if m:
            self.name = m.group(1)
            return None
        m = re.match(r'^\s*"version":\s*"==([^"]+)"', line)
        return Found("pypi", self.name, m.group(1)) if m and self.name and fresh else None


class Requirements(_Reader):
    ROW = re.compile(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)")

    def feed(self, line, fresh=True):
        m = self.ROW.match(line) if fresh else None
        return Found("pypi", m.group(1), m.group(2)) if m else None


class GemfileLock(_Reader):
    def __init__(self):
        self.section, self.host = "", ""

    def feed(self, line, fresh=True):
        if line[:1].isupper():
            self.section, self.host = line.strip(), ""
            return None
        m = re.match(r"^  remote:\s*(\S+)", line)
        if m:
            self.host = _host(m.group(1))
            return None
        m = re.match(r"^ {4}([\w.-]+) \(([^)\s]+)\)\s*$", line)
        if not m or not fresh or self.section not in ("GEM", ""):
            return None
        return Found("rubygems", m.group(1), m.group(2).split("-", 1)[0], self.host)


class ComposerLock(_Reader):
    def __init__(self):
        self.name = ""

    def feed(self, line, fresh=True):
        m = re.match(r'^\s*"(name|version)":\s*"([^"]+)"', line)
        if not m:
            return None
        if m.group(1) == "name":
            self.name = m.group(2) if "/" in m.group(2) else ""
            return None
        return Found("packagist", self.name, m.group(2)) if self.name and fresh else None


class GoSum(_Reader):
    def feed(self, line, fresh=True):
        m = re.match(r"^(\S+) (v[^\s/]+) h1:", line) if fresh else None  # '/go.mod' lines were never downloaded
        return Found("go", m.group(1), m.group(2)) if m else None


class NugetLock(_Reader):
    def __init__(self):
        self.name = ""

    def feed(self, line, fresh=True):
        m = re.match(r'^\s*"([^"]+)":\s*\{', line)
        if m:
            self.name = m.group(1)
            return None
        m = re.match(r'^\s*"resolved":\s*"(\d[^"]*)"', line)
        return Found("nuget", self.name, m.group(1)) if m and self.name and fresh else None


READERS = {
    "package-lock.json": NpmLock, "npm-shrinkwrap.json": NpmLock, ".package-lock.json": NpmLock,
    "yarn.lock": YarnLock, "pnpm-lock.yaml": PnpmLock, "lock.yaml": PnpmLock, "bun.lock": BunLock,
    "poetry.lock": lambda: TomlLock("pypi", False), "pdm.lock": lambda: TomlLock("pypi", False),
    "uv.lock": lambda: TomlLock("pypi", True), "Cargo.lock": lambda: TomlLock("crates", True),
    "Pipfile.lock": PipfileLock, "Gemfile.lock": GemfileLock, "composer.lock": ComposerLock,
    "go.sum": GoSum, "packages.lock.json": NugetLock,
}
_REQ = re.compile(r"^(?:.*[-_.])?(?:requirements|constraints)(?:[-_.].*)?\.txt$", re.I)

# For git: the names above except the ones that only exist inside node_modules.
HISTORY_NAMES = [n for n in READERS if n not in (".package-lock.json", "lock.yaml", "packages.lock.json")] + [
    "*requirements*.txt", "*constraints*.txt"]


def reader_for(filename: str) -> Optional[_Reader]:
    make = READERS.get(filename)
    if make:
        return make()
    return Requirements() if _REQ.match(filename) else None


def is_lockfile(filename: str) -> bool:
    return filename in READERS and filename not in (".package-lock.json", "lock.yaml") or (
        filename.endswith(".txt") and bool(_REQ.match(filename)))


def read_file(path: str, filename: str, limit: int = 300 * 1024 * 1024) -> Iterator[Found]:
    reader = reader_for(filename)
    if not reader:
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        size = 0
        for line in fh:
            size += len(line)
            if size > limit:
                raise OSError("the file is too large")
            found = reader.feed(line)
            if found:
                yield found


class DiffReader:
    """feed() takes 'git log -p' output line by line and returns (file, '+' or '-', what) items."""

    def __init__(self):
        self.path, self.inside = "", False
        self.old: Optional[_Reader] = None
        self.new: Optional[_Reader] = None

    def feed(self, line: str) -> List[Tuple[str, str, Found]]:
        if line.startswith("diff --git "):
            self.path, self.inside, self.old, self.new = "", False, None, None
            return []
        mark = line[:1]
        if mark == "@" and line.startswith("@@"):
            name = self.path.rsplit("/", 1)[-1]
            self.old, self.new, self.inside = reader_for(name), reader_for(name), True
            return []
        if not self.inside:
            if line.startswith(("--- ", "+++ ")):
                p = line[4:].rstrip("\r\n\t").strip('"')
                if p != "/dev/null":
                    self.path = p[2:] if p[:2] in ("a/", "b/") else p
            return []
        if not self.new or not self.old:
            return []
        out = []
        if mark == "+":
            out.append(("+", self.new.feed(line[1:])))
        elif mark == "-":
            out.append(("-", self.old.feed(line[1:])))
        elif mark == " ":
            out.append(("-", self.old.feed(line[1:], fresh=False)))
            out.append(("+", self.new.feed(line[1:], fresh=False)))
        return [(self.path, sign, f) for sign, f in out if f]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""

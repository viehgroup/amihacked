"""Everything seen on this computer: which package, which version, where, when, and how we know."""

import time
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from .names import PUBLIC_HOSTS, clean_name

# How we know a version was here, strongest first.
RAN = "ran"                # its install script ran on this computer
INSTALLED = "installed"    # it is installed right now
KEPT = "kept"              # an old copy is still lying in a project
DOWNLOADED = "downloaded"  # a package manager downloaded it to this computer
LISTED = "listed"          # a project's lockfile asks for it
WAS_LISTED = "was_listed"  # an older version of the lockfile asked for it

STRONG = (RAN, INSTALLED, KEPT, DOWNLOADED)
ORDER = {k: i for i, k in enumerate((RAN, INSTALLED, KEPT, DOWNLOADED, LISTED, WAS_LISTED))}
KEEP = 6  # pieces of evidence of one kind to keep per version


class Evidence(NamedTuple):
    kind: str
    where: str
    when: Optional[float] = None    # seconds since 1970
    until: Optional[float] = None
    how: str = ""                   # "npm cache", "git history", ...
    private: str = ""               # the host, when it did not come from a public registry


class Inventory:
    def __init__(self):
        self.seen: Dict[str, Dict[str, Dict[str, List[Evidence]]]] = {}
        self.slugs: Dict[str, Dict[str, List[Evidence]]] = {}  # '@scope-name' where the '/' got lost
        self.counts: Dict[str, int] = {}

    def add(self, eco: str, name: str, version: str, ev: Evidence, slug: bool = False) -> None:
        if not name or not version or len(name) > 300 or len(version) > 200:
            return
        if slug:
            versions = self.slugs.setdefault(name, {})
        else:
            versions = self.seen.setdefault(eco, {}).setdefault(clean_name(eco, name), {})
        items = versions.get(version)
        if items is None:
            versions[version] = [ev]
            return
        same = [e for e in items if e.kind == ev.kind]
        if any(e.where == ev.where for e in same):
            i = next(i for i, e in enumerate(items) if e.kind == ev.kind and e.where == ev.where)
            items[i] = _merge(items[i], ev)
        elif len(same) < KEEP:
            items.append(ev)

    def total(self, kinds: Iterable[str]) -> int:
        kinds = set(kinds)
        n = 0
        for by_name in list(self.seen.values()) + [self.slugs]:
            for versions in by_name.values():
                for items in versions.values():
                    if any(e.kind in kinds for e in items):
                        n += 1
        return n

    def bump(self, what: str, n: int = 1) -> None:
        self.counts[what] = self.counts.get(what, 0) + n


def _merge(a: Evidence, b: Evidence) -> Evidence:
    whens = [t for t in (a.when, b.when) if t]
    untils = [t for t in (a.until, b.until) if t]
    return a._replace(when=min(whens) if whens else None, until=max(untils) if untils else None,
                      private=a.private or b.private)


def private_host(host: str) -> str:
    return "" if not host or host in PUBLIC_HOSTS else host


def parse_iso(text: str) -> Optional[float]:
    """'2026-12-22T14:10:03Z' or '...+05:30' -> seconds since 1970"""
    from datetime import datetime
    try:
        return datetime.fromisoformat(text.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def day(t: Optional[float]) -> str:
    return time.strftime("%b %d, %Y", time.localtime(t)).replace(" 0", " ") if t else ""


def day_and_time(t: Optional[float]) -> str:
    return day(t) + time.strftime(" at %H:%M", time.localtime(t)) if t else ""


def sort_evidence(items: List[Evidence]) -> List[Evidence]:
    return sorted(items, key=lambda e: (ORDER.get(e.kind, 9), e.when or 0))


Pair = Tuple[str, str]

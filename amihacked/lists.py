"""The lists of bad packages, extensions and attacks: open them, keep them fresh, look things up."""

import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

from . import __version__
from .inventory import STRONG, Evidence, Inventory, parse_iso, sort_evidence
from .names import clean_name, matches
from .places import Computer

BUNDLED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
REMOTE = "https://raw.githubusercontent.com/viehgroup/amihacked/main/amihacked/data/"
FILES = ("npm.tsv", "pypi.tsv", "rubygems.tsv", "nuget.tsv", "crates.tsv", "go.tsv", "packagist.tsv",
         "extensions.tsv", "leftovers.tsv", "attacks.json")
MAX_FILE = 80 * 1024 * 1024
TOO_OLD = 3  # days


class Lists:
    def __init__(self, folder: str):
        self.folder = folder
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as fh:
            self.manifest = json.load(fh)
        self.built: str = self.manifest["built"]
        self.counts: Dict[str, int] = self.manifest["counts"]
        with open(os.path.join(folder, "attacks.json"), encoding="utf-8") as fh:
            self.attacks: List[dict] = json.load(fh)
        self.by_id = {a["id"]: a for a in self.attacks}

    @property
    def packages(self) -> int:
        return sum(self.counts.get(f[:-4], 0) for f in FILES[:7])

    @property
    def age(self) -> float:
        return (time.time() - (parse_iso(self.built) or 0)) / 86400

    def rows(self, name: str) -> Iterator[List[str]]:
        try:
            with open(os.path.join(self.folder, name), encoding="utf-8", newline="") as fh:
                for line in fh:
                    yield line.rstrip("\r\n").split("\t")
        except FileNotFoundError:
            return


# ------------------------------------------------------------------ keeping them fresh

def fetch(url: str, timeout: float = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"amihacked/{__version__}", "Accept-Encoding": "gzip"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(MAX_FILE + 1)
            if r.headers.get("Content-Encoding") == "gzip":
                data = zlib.decompressobj(31).decompress(data, MAX_FILE + 1)
    except urllib.error.URLError as e:
        # Some Python installs, often on a Mac, come without certificates. The system's curl has them.
        curl = next((p for p in ("/usr/bin/curl", "C:\\Windows\\System32\\curl.exe") if os.path.isfile(p)), None)
        if not isinstance(e.reason, ssl.SSLError) or not curl:
            raise
        run = subprocess.run([curl, "-fsSL", "--proto", "=https", "--max-time", str(int(timeout) + 40), url],
                             capture_output=True)
        if run.returncode:
            raise
        data = run.stdout
    if len(data) > MAX_FILE:
        raise ValueError("the download is too large")
    return data


def open_lists(pc: Computer, offline: bool = False, folder: Optional[str] = None) -> Tuple[Lists, str]:
    """The newest lists we can get, and a warning when they are too old to trust."""
    if folder:
        return Lists(folder), ""
    store = os.path.join(pc.cache_home, "amihacked")
    best = _newest([BUNDLED] + [os.path.join(store, d) for d in _ls(store) if d.startswith("lists-")])
    if offline:
        return _need(best), _too_old(_need(best), "--offline stops updates")
    try:
        raw = fetch(REMOTE + "manifest.json")
        manifest = json.loads(raw)
        _check_manifest(manifest)
        if best and manifest["built"] <= best.built:
            return best, _too_old(best, "no newer ones exist")
        fresh = _download(store, manifest, raw, best)
        for d in _ls(store):
            old = os.path.join(store, d)
            if d.startswith("lists-") and old != fresh.folder:
                shutil.rmtree(old, ignore_errors=True)
        return fresh, _too_old(fresh, "no newer ones exist")
    except (OSError, ValueError, KeyError, TypeError, zlib.error, subprocess.SubprocessError) as e:
        return _need(best), _too_old(_need(best), f"they could not be updated: {_short(e)}")


def _too_old(lists: Lists, why: str) -> str:
    if lists.age <= TOO_OLD:
        return ""
    return f"The lists are {int(lists.age)} days old and {why}. Newer attacks are missing."


def _need(lists: Optional[Lists]) -> Lists:
    if lists is None:
        raise SystemExit("amihacked: the lists are missing and could not be downloaded. Try again with internet access.")
    return lists


def _short(e: Exception) -> str:
    reason = getattr(e, "reason", None) or e
    return re.sub(r"\s+", " ", str(reason))[:90] or type(e).__name__


def _newest(folders: List[str]) -> Optional[Lists]:
    best = None
    for f in folders:
        try:
            one = Lists(f)
            _check_manifest(one.manifest)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if best is None or one.built > best.built:
            best = one
    return best


def _check_manifest(m: dict) -> None:
    if not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", m["built"]) or m["counts"]["npm"] < 50000:
        raise ValueError("the list looks wrong")
    if set(FILES) - set(m["sha256"]):
        raise ValueError("the list is incomplete")


def _download(store: str, manifest: dict, raw: bytes, have: Optional[Lists]) -> Lists:
    os.makedirs(store, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="new-", dir=store)
    try:
        for name in FILES:
            want = manifest["sha256"][name]
            if have and have.manifest["sha256"].get(name) == want:
                shutil.copyfile(os.path.join(have.folder, name), os.path.join(tmp, name))
                continue
            data = fetch(REMOTE + name, 60)
            if hashlib.sha256(data).hexdigest() != want:
                raise ValueError(f"{name} did not arrive in one piece")
            with open(os.path.join(tmp, name), "wb") as fh:
                fh.write(data)
        with open(os.path.join(tmp, "manifest.json"), "wb") as fh:
            fh.write(raw)
        Lists(tmp)
        final = os.path.join(store, "lists-" + re.sub(r"\D", "", manifest["built"]))
        shutil.rmtree(final, ignore_errors=True)
        os.replace(tmp, final)
        return Lists(final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _ls(path: str) -> List[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


# ------------------------------------------------------------------ looking things up

class Hit(NamedTuple):
    eco: str
    name: str
    version: str
    sure: bool                  # it was on this computer, and it is bad
    attack: str = ""            # id of an attack file, when we know more
    record: str = ""            # MAL-2026-12345
    date: str = ""
    clash: str = ""             # why this may be the person's own package with the same name
    evidence: Tuple[Evidence, ...] = ()
    note: str = ""


def attack_packages(lists: Lists) -> Dict[Tuple[str, str], List[Tuple[str, str]]]:
    out: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
    for a in lists.attacks:
        for eco, names in a.get("packages", {}).items():
            for name, versions in names.items():
                out.setdefault((eco, clean_name(eco, name)), []).append((" ".join(versions), a["id"]))
    return out


def find_packages(inv: Inventory, lists: Lists, scopes: Optional[dict] = None, index: str = "") -> List[Hit]:
    """scopes and index: company registries from the npm and pip settings, to spot a company's own packages."""
    hits: Dict[Tuple[str, str, str], Hit] = {}

    def company(eco: str, name: str) -> str:
        return (scopes or {}).get(name.split("/", 1)[0], "") if eco == "npm" else index if eco == "pypi" else ""

    def check(eco, name, versions, spec, record="", date="", attack=""):
        for version, items in versions.items():
            m = matches(eco, version, spec)
            if not m:
                continue
            key = (eco, name, version)
            old = hits.get(key)
            evidence = tuple(sort_evidence(list(old.evidence if old else ()) + [
                e for e in items if not old or e not in old.evidence]))
            strong = [e for e in evidence if e.kind in STRONG]
            clash = ""
            if m.whole and not m.exact:
                known = [t for t in spec.split(" ") if t[:1] not in "*<>"]
                private = next((e.private for e in evidence if e.private), "")
                if private and all(e.private for e in evidence if e.kind in STRONG or e.private):
                    clash = f"yours came from {private}"
                elif company(eco, name):
                    clash = f"your settings also install from {company(eco, name)}"
                elif known and not attack:
                    clash = "the known bad versions are " + ", ".join(known[:4])
            if old and not old.clash:
                clash = ""
            hits[key] = Hit(eco, name, version, bool(strong) and not clash, attack or (old.attack if old else ""),
                            record or (old.record if old else ""), date or (old.date if old else ""), clash, evidence)

    ours = attack_packages(lists)
    for eco, names in list(inv.seen.items()):
        for name, versions in names.items():
            for spec, attack in ours.get((eco, name), ()):
                check(eco, name, versions, spec, attack=attack)
        for row in lists.rows(f"{eco}.tsv"):
            versions = names.get(row[0])
            if versions:
                row += [""] * (5 - len(row))
                check(eco, row[0], versions, row[1], row[2], row[3], row[4])
    if inv.slugs:
        for (eco, name), entries in ours.items():
            versions = inv.slugs.get(name.replace("/", "-", 1)) if eco == "npm" and name[:1] == "@" else None
            for spec, attack in entries if versions else ():
                check(eco, name, versions, spec, attack=attack)
        for row in lists.rows("npm.tsv"):
            versions = inv.slugs.get(row[0].replace("/", "-", 1)) if row[0][:1] == "@" else None
            if versions:
                row += [""] * (5 - len(row))
                check("npm", row[0], versions, row[1], row[2], row[3], row[4])
    return sorted(hits.values(), key=lambda h: (not h.sure, h.eco, h.name, h.version))


def lookup(lists: Lists, eco: str, name: str, version: str = "") -> List[Tuple[str, str, str, str]]:
    """(versions, record, date, attack id) for one package, or [] when nothing bad is known."""
    name = clean_name(eco, name)
    out = []
    for spec, attack in attack_packages(lists).get((eco, name), ()):
        if not version or matches(eco, version, spec):
            out.append((spec, "", lists.by_id[attack]["date"], attack))
    for row in lists.rows(f"{eco}.tsv"):
        if row[0] == name and (not version or matches(eco, version, row[1])):
            row += [""] * (5 - len(row))
            out.append((row[1], row[2], row[3], row[4]))
    return out

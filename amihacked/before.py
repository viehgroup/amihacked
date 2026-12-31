"""What was on this computer before: download caches, npm's logs and the git history of lockfiles.

Bad versions are usually pulled within hours, and the next update wipes them from
node_modules or site-packages. These places keep a memory for months.
"""

import glob
import gzip
import json
import os
import re
import subprocess
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

from . import locks
from .inventory import DOWNLOADED, INSTALLED, RAN, WAS_LISTED, Evidence, Inventory, parse_iso, private_host
from .names import from_folder, from_name_at_version, from_npm_url, from_python_file
from .now import Machine, yarn_zip_names
from .places import Computer

Tell = Callable[[str], None]


def caches(pc: Computer, m: Machine, tell: Tell = lambda s: None) -> None:
    steps = [("npm", npm), ("yarn", yarn), ("pnpm", pnpm), ("bun", bun), ("pip", pip), ("uv", uv),
             ("Python", wheel_folders), ("Rust", cargo), ("Ruby", gems), ("NuGet", nuget), ("Go", go)]
    for label, fn in steps:
        tell(f"looking back through the {label} cache")
        try:
            fn(pc, m)
        except OSError as e:
            m.unfinished.append(f"The {label} cache could not be read: {e}")


# ------------------------------------------------------------------ JavaScript

def npm(pc: Computer, m: Machine) -> None:
    for cache in pc.npm_caches():
        index = os.path.join(cache, "_cacache", "index-v5")
        for folder, _, files in os.walk(index):
            for fn in files:
                _npm_index(m.inv, os.path.join(folder, fn), index)
        for log in sorted(glob.glob(os.path.join(glob.escape(cache), "_logs", "*.log"))):
            _npm_log(m.inv, log)


def _npm_index(inv: Inventory, path: str, index: str) -> None:
    """Each line is a checksum, a tab and JSON. A line about a .tgz file means npm downloaded it."""
    try:
        if not os.path.isfile(path):
            return
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if ".tgz" not in line:
                    continue
                try:
                    entry = json.loads(line.split("\t", 1)[1])
                except (ValueError, IndexError, RecursionError):
                    continue
                key, when = entry.get("key"), entry.get("time")
                if not isinstance(key, str) or not entry.get("integrity"):
                    continue
                at = key.find("http")
                d = from_npm_url(key[at:]) if at >= 0 else None
                if d:
                    inv.add("npm", d.name, d.version, Evidence(
                        DOWNLOADED, index, when / 1000 if isinstance(when, (int, float)) else None, None,
                        "npm cache", private_host(d.host)))
    except OSError:
        pass


_LOG_TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d)_(\d\d)_(\d\d)")
_LOG_RUN = re.compile(r"\binfo run (@?[^@\s]+)@(\d\S*) (?:preinstall|install|postinstall) ")
_LOG_URL = re.compile(r"\bhttp (?:fetch GET 200|cache \S+@)\s*(https?://\S+?\.tgz)")


def _npm_log(inv: Inventory, path: str) -> None:
    r = _LOG_TIME.search(os.path.basename(path))
    when = parse_iso(f"{r.group(1)}T{r.group(2)}:{r.group(3)}:{r.group(4)}Z") if r else None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > 100 * 1024 * 1024:
            return
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                r = _LOG_RUN.search(line)
                if r:
                    inv.add("npm", r.group(1), r.group(2), Evidence(RAN, path, when, None, "npm log"))
                    continue
                r = _LOG_URL.search(line)
                d = from_npm_url(r.group(1)) if r else None
                if d:
                    inv.add("npm", d.name, d.version,
                            Evidence(DOWNLOADED, path, when, None, "npm log", private_host(d.host)))
    except OSError:
        pass


_YARN1 = re.compile(r"^npm-(@?.+?)-(\d+\.\d+\.\d+.*?)-[0-9a-f]{40}(?:-integrity)?$")


def yarn(pc: Computer, m: Machine) -> None:
    for cache in pc.yarn_caches():
        folders = [cache] + [os.path.join(cache, d) for d in _ls(cache) if re.match(r"^v\d+$", d)]
        for folder in folders:
            for name in _ls(folder):
                r = _YARN1.match(name)
                if r:
                    path = os.path.join(folder, name)
                    m.inv.add("npm", r.group(1), r.group(2),
                              Evidence(DOWNLOADED, folder, _mtime(path), None, "yarn cache"),
                              slug=r.group(1).startswith("@"))
        for name, version, path in yarn_zip_names(cache):
            m.inv.add("npm", name, version, Evidence(DOWNLOADED, cache, _mtime(path), None, "yarn cache"),
                      slug=name.startswith("@"))


def pnpm(pc: Computer, m: Machine) -> None:
    for store in pc.pnpm_stores():
        index = os.path.join(store, "index")
        for folder, _, files in os.walk(index):
            for fn in files:
                r = re.match(r"^[0-9a-f]{20,}-(.+)\.(?:json|mpk)$", fn)
                hit = from_name_at_version(r.group(1)) if r else None
                if hit:
                    m.inv.add("npm", hit[0], hit[1], Evidence(DOWNLOADED, index, _mtime(os.path.join(folder, fn)),
                                                              None, "pnpm store"))
        if os.path.isfile(os.path.join(store, "index.db")):
            _pnpm_db(m, os.path.join(store, "index.db"))
        elif not os.path.isdir(index) and os.path.isdir(os.path.join(store, "files")):
            _old_pnpm(m, os.path.join(store, "files"))


def _pnpm_db(m: Machine, path: str) -> None:
    """Newer pnpm keeps the same list in a small database. Read it without changing it."""
    import sqlite3
    from urllib.parse import quote
    try:
        db = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=5)
        try:
            tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for t in tables:
                for row in db.execute('SELECT * FROM "{}"'.format(t.replace('"', '""'))):
                    for cell in row:
                        text = cell if isinstance(cell, str) else ""
                        r = re.search(r"(?:^|[\t\s|])(@?[^@\s|]+@\d[^\s|]*)$", text)
                        hit = from_name_at_version(r.group(1)) if r else None
                        if hit:
                            m.inv.add("npm", hit[0], hit[1], Evidence(DOWNLOADED, path, None, None, "pnpm store"))
        finally:
            db.close()
    except sqlite3.Error as e:
        m.unfinished.append(f"The pnpm store could not be read: {e}")


def _old_pnpm(m: Machine, files: str) -> None:
    for path in glob.iglob(os.path.join(glob.escape(files), "*", "*-index.json")):
        try:
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                head = fh.read(600)
        except OSError:
            continue
        n, v = re.search(r'"name":"([^"]+)"', head), re.search(r'"version":"([^"]+)"', head)
        if n and v:
            m.inv.add("npm", n.group(1), v.group(1), Evidence(DOWNLOADED, files, _mtime(path), None, "pnpm store"))


def bun(pc: Computer, m: Machine) -> None:
    for cache in pc.bun_caches():
        for name in _ls(cache):
            inner = [f"{name}/{x}" for x in _ls(os.path.join(cache, name))] if name[:1] == "@" and "@" not in name[1:] \
                else [name]
            for full in inner:
                hit = from_name_at_version(full.split("@@", 1)[0])
                if hit:
                    m.inv.add("npm", hit[0], hit[1], Evidence(DOWNLOADED, cache, _mtime(os.path.join(cache, full)),
                                                              None, "bun cache"))


# ------------------------------------------------------------------ Python

def pip(pc: Computer, m: Machine) -> None:
    """pip names its cache files by a hash, so look inside each one for the package's own label."""
    for cache in pc.pip_caches():
        for sub in ("http-v2", "http"):
            top = os.path.join(cache, sub)
            for folder, _, files in os.walk(top):
                for fn in files:
                    path = os.path.join(folder, fn)
                    hit = _inside(path)
                    if hit:
                        m.inv.add("pypi", hit[0], hit[1],
                                  Evidence(DOWNLOADED, top, _mtime(path), None, "pip cache"))
        built = os.path.join(cache, "wheels")
        for folder, _, files in os.walk(built):
            for fn in files:
                hit = from_python_file(fn)
                if hit:
                    m.inv.add("pypi", hit[0], hit[1],
                              Evidence(DOWNLOADED, built, _mtime(os.path.join(folder, fn)), None, "pip cache"))


_WHEEL_LABEL = re.compile(rb"([\w.!+]+-[\w.!+]+)\.dist-info/(?:METADATA|WHEEL|RECORD)")


def _inside(path: str) -> Optional[Tuple[str, str]]:
    """Name and version of the wheel or source archive in this file.

    Only small, fixed amounts are read, so an archive built to blow up can't.
    """
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            head = fh.read(4096)
            if b"PK\x03\x04" in head:
                return _wheel_label(fh)
            at = head.find(b"\x1f\x8b\x08")
            if at >= 0:
                fh.seek(at)
                return _source_label(fh)
    except (OSError, EOFError, ValueError, zlib.error):
        pass
    return None


def _wheel_label(fh) -> Optional[Tuple[str, str]]:
    """The table of contents is at the end of a zip file."""
    size = fh.seek(0, os.SEEK_END)
    fh.seek(max(0, size - 70000))
    tail = fh.read()
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or len(tail) < at + 22:
        return None
    length = int.from_bytes(tail[at + 12:at + 16], "little")
    end = size - len(tail) + at
    fh.seek(max(0, end - min(length, 8 * 1024 * 1024)))
    found = _WHEEL_LABEL.findall(fh.read(8 * 1024 * 1024))
    return from_folder(found[-1].decode("ascii", "replace") + ".dist-info") if found else None


def _source_label(fh) -> Optional[Tuple[str, str]]:
    """The first folder in a source archive is 'name-version/'."""
    with gzip.GzipFile(fileobj=fh) as gz:
        data = gz.read(300 * 1024)
    at = 0
    while at + 512 <= len(data):
        block = data[at:at + 512]
        if not block[0]:
            return None
        kind = block[156:157]
        if kind not in (b"x", b"g", b"L", b"K"):  # those hold notes about the next entry
            name = block[:100].split(b"\0", 1)[0].decode("utf-8", "replace")
            return from_folder(re.sub(r"^(?:\./)+", "", name).split("/", 1)[0])
        size = int(block[124:136].strip(b" \0") or b"0", 8)
        at += 512 + (size + 511) // 512 * 512
    return None


def uv(pc: Computer, m: Machine) -> None:
    for cache in pc.uv_caches():
        for group in _ls(cache):
            top = os.path.join(cache, group)
            if group.startswith("archive-v"):
                for box in _ls(top):
                    for name in _ls(os.path.join(top, box)):
                        hit = from_folder(name) if name.endswith(".dist-info") else None
                        if hit:
                            m.inv.add("pypi", hit[0], hit[1], Evidence(
                                DOWNLOADED, top, _mtime(os.path.join(top, box)), None, "uv cache"))
            elif group.startswith(("wheels-v", "sdists-v")):
                for pkg in _ls(os.path.join(top, "pypi")):
                    base = os.path.join(top, "pypi", pkg)
                    for entry in _ls(base):  # '1.15.0', '1.15.0-py2.py3-none-any' or the same with .http, .msgpack
                        version = re.sub(r"\.(?:http|msgpack|rkyv|rev|lock)$", "", entry).split("-", 1)[0]
                        if version[:1].isdigit():
                            m.inv.add("pypi", pkg, version, Evidence(
                                DOWNLOADED, os.path.join(top, "pypi"), _mtime(os.path.join(base, entry)), None,
                                "uv cache"))


def wheel_folders(pc: Computer, m: Machine) -> None:
    for top in pc.wheel_folders():
        for folder, _, files in os.walk(top):
            for fn in files:
                hit = from_python_file(fn)
                if hit:
                    m.inv.add("pypi", hit[0], hit[1], Evidence(
                        DOWNLOADED, top, _mtime(os.path.join(folder, fn)), None, "download cache"))


# ------------------------------------------------------------------ Rust, Ruby, NuGet, Go

def cargo(pc: Computer, m: Machine) -> None:
    registry = os.path.join(pc.cargo_home(), "registry")
    for kind in ("cache", "src"):
        for host in _ls(os.path.join(registry, kind)):
            folder = os.path.join(registry, kind, host)
            for name in _ls(folder):
                hit = from_folder(name)
                if hit:
                    m.inv.add("crates", hit[0], hit[1], Evidence(
                        DOWNLOADED, folder, _mtime(os.path.join(folder, name)), None, "cargo cache",
                        "" if "crates.io" in host else re.sub(r"-[0-9a-f]{16}$", "", host)))


def gems(pc: Computer, m: Machine) -> None:
    for home in pc.gem_folders():
        for sub, kind, end in (("specifications", INSTALLED, ".gemspec"), ("cache", DOWNLOADED, ".gem")):
            folder = os.path.join(home, sub)
            for name in _ls(folder):
                hit = from_folder(name) if name.endswith(end) else None
                if hit:
                    m.inv.add("rubygems", hit[0], hit[1], Evidence(
                        kind, folder, _mtime(os.path.join(folder, name)), None, "" if kind == INSTALLED else "gem cache"))


def nuget(pc: Computer, m: Machine) -> None:
    for top in pc.nuget_folders():
        for pkg in _ls(top):
            for version in _ls(os.path.join(top, pkg)):
                if version[:1].isdigit():
                    m.inv.add("nuget", pkg, version, Evidence(
                        DOWNLOADED, top, _mtime(os.path.join(top, pkg, version)), None, "NuGet cache"))


def go(pc: Computer, m: Machine) -> None:
    for mod in pc.go_caches():
        top = os.path.join(mod, "cache", "download")
        for folder, _, files in os.walk(top):
            if os.path.basename(folder) != "@v":
                continue
            name = os.path.relpath(os.path.dirname(folder), top).replace(os.sep, "/")
            name = re.sub(r"!([a-z])", lambda r: r.group(1).upper(), name)
            for fn in files:
                if fn.endswith(".zip"):
                    m.inv.add("go", name, fn[:-4], Evidence(DOWNLOADED, top, _mtime(os.path.join(folder, fn)), None,
                                                            "Go cache"))


# ------------------------------------------------------------------ git history

def find_git(pc: Computer) -> Optional[str]:
    """git from PATH only, never from the current folder: a stranger's project could hold a fake one."""
    names = ["git.exe"] if pc.system == "windows" else ["git"]
    here = os.path.realpath(os.getcwd())
    for folder in (pc.env.get("PATH") or os.defpath).split(os.pathsep):
        folder = folder.strip('"')
        if not folder or not os.path.isabs(folder) or os.path.realpath(folder) == here:
            continue
        for n in names:
            p = os.path.join(folder, n)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None


# A project's own git settings can name programs to run. Switch every one of those off.
SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.pager=cat",
        "-c", "diff.external=", "-c", "log.showSignature=false", "-c", "gpg.program=false",
        "-c", "core.sshCommand=false", "-c", "protocol.allow=never", "-c", "color.ui=never",
        "-c", "core.quotepath=off", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
        "-c", "log.diffMerges=off"]


def git_history(pc: Computer, m: Machine, days: int, seconds: float = 90, tell: Tell = lambda s: None) -> int:
    git = find_git(pc)
    if not m.repos:
        return 0
    if not git:
        m.unfinished.append("git was not found, so the history of your projects was not checked.")
        return 0
    env = {k: v for k, v in pc.env.items() if not k.startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_PAGER="cat", LC_ALL="C",
               GIT_CONFIG_NOSYSTEM="1")
    done, lock = [0], threading.Lock()

    def one(repo: str):
        result = _one_repo(git, repo, env, days, seconds)
        with lock:
            done[0] += 1
            tell(f"looking back through git history ({done[0]} of {len(m.repos)} projects)")
        return repo, result

    read = 0
    with ThreadPoolExecutor(max_workers=min(8, (os.cpu_count() or 2) + 2)) as pool:
        for repo, (found, problem) in pool.map(one, m.repos):
            if problem:
                m.unfinished.append(f"The git history of {pc.show(repo)} was not fully checked: {problem}")
            else:
                read += 1
            for (path, f), (first, last) in found.items():
                m.inv.add(f.eco, f.name, f.version, Evidence(
                    WAS_LISTED, os.path.join(repo, *path.split("/")), first, last, "git history", private_host(f.host)))
    return read


def _one_repo(git: str, repo: str, env: dict, days: int, seconds: float):
    """Which versions entered a lockfile, when, and when they left again."""
    cmd = [git, *SAFE, "--no-pager", "-C", repo, "log", "HEAD", "--branches", "--no-ext-diff", "--no-textconv",
           "--no-color", "--no-show-signature", "--no-renames", "-p", "-U2",
           f"--since={days}.days", "--format=%x00%ct", "--"] + [f":(glob)**/{n}" for n in locks.HISTORY_NAMES]
    found: Dict[tuple, list] = {}
    problem = ""
    try:
        run = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env,
                               cwd=os.path.dirname(git))
    except OSError as e:
        return {}, str(e)
    late = threading.Event()

    def stop():
        late.set()
        run.kill()

    timer = threading.Timer(seconds, stop)
    timer.start()
    errors: List[bytes] = []
    drain = threading.Thread(target=lambda: errors.append(run.stderr.read(4000)), daemon=True)
    drain.start()
    when = 0.0
    diff = locks.DiffReader()
    try:
        for raw in run.stdout:
            if raw[:1] == b"\0":
                try:
                    when = float(raw[1:])
                except ValueError:
                    pass
                diff = locks.DiffReader()
                continue
            if len(raw) > 20000:
                raw = raw[:20000]
            for path, sign, f in diff.feed(raw.decode("utf-8", "replace")):
                span = found.setdefault((path, f), [None, None])
                if sign == "+":
                    span[0] = min(span[0], when) if span[0] else when
                else:
                    span[1] = max(span[1], when) if span[1] else when
    finally:
        timer.cancel()
        run.stdout.close()
        run.wait()
        drain.join(2)
        run.stderr.close()
    if late.is_set():
        problem = f"it took longer than {int(seconds)} seconds"
    elif run.returncode:
        text = (errors[0] if errors else b"").decode("utf-8", "replace").strip()
        if "does not have any commits" in text or "bad revision 'HEAD'" in text or "ambiguous argument 'HEAD'" in text:
            return {}, ""
        if "dubious ownership" in text:
            problem = "it belongs to another user of this computer"
        else:
            problem = text.splitlines()[-1][:160] if text else f"git stopped with code {run.returncode}"
    return {k: tuple(v) for k, v in found.items()}, problem


# ------------------------------------------------------------------ small helpers

def _ls(path: str) -> List[str]:
    try:
        return os.listdir(path)
    except OSError:
        return []


def _mtime(path: str) -> Optional[float]:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None

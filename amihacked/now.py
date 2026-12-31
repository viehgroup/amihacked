"""What is on this computer right now: projects, installed packages, editor extensions, AI skills."""

import json
import os
import re
import sys
import time
from typing import Callable, List, NamedTuple, Optional

from . import locks
from .inventory import DOWNLOADED, INSTALLED, KEPT, LISTED, Evidence, Inventory, private_host
from .names import from_folder, from_name_at_version
from .places import Computer

# Folders that hold no projects, or that other checks read in a faster way.
SKIP = {".git", ".hg", ".svn", "__pycache__", ".cache", ".npm", ".pnpm-store", ".gradle", ".m2", ".rustup",
        ".android", ".Trash", ".Trashes", "$RECYCLE.BIN", "System Volume Information", ".docker", ".mypy_cache",
        ".pytest_cache", ".tox-cache", ".terraform", ".next", ".nuxt", ".turbo", ".parcel-cache", ".idea",
        "DerivedData", "Pods", ".dartTool", ".dart_tool", ".pub-cache", ".conan", ".ccache", ".rbenv", ".rvm",
        ".pyenv", ".nvm", ".volta", ".asdf", ".nuget", ".bun", "extensions-cache"}
SKIP_IN_HOME = {"Library", "AppData", ".cargo", ".gem", ".vscode", ".vscode-insiders", ".vscode-server",
                ".vscode-oss", ".cursor-server", ".windsurf-server", "miniconda3", "anaconda3", "miniforge3",
                "mambaforge", "Applications", "Music", "Movies", "Pictures", "Photos"}
SKIP_PAIRS = {("pkg", "go"), ("pnpm", "share"), ("containers", "share"), ("Steam", "share"), ("flatpak", "share"),
              ("Trash", "share"), ("docker", "share"), ("state", ".local")}


class Machine:
    """Everything the walk and the readers found."""

    def __init__(self):
        self.inv = Inventory()
        self.lockfiles: List[str] = []
        self.repos: List[str] = []
        self.projects: set = set()
        self.site_packages: List[str] = []
        self.skills: List[str] = []
        self.skill_locks: List[str] = []
        self.npmrcs: List[str] = []
        self.extensions: list = []
        self.unreadable: List[str] = []
        self.other_disks: List[str] = []
        self.unfinished: List[str] = []
        self.env_files = 0
        self._done = set()

    def once(self, path: str) -> bool:
        real = os.path.realpath(path)
        if real in self._done:
            return False
        self._done.add(real)
        return True


def is_link(e: os.DirEntry) -> bool:
    """A link, or a junction, which is how Windows links folders. Every Windows home folder has a dozen
    old ones, such as 'Application Data', that nobody can open."""
    if e.is_symlink():
        return True
    return os.name == "nt" and getattr(e.stat(follow_symlinks=False), "st_reparse_tag", 0) == 0xA0000003


def walk(pc: Computer, m: Machine, roots: List[str], tell: Callable[[str], None] = lambda s: None,
         whole_home: bool = False) -> None:
    """Find projects without opening more than the few files that matter."""
    drives = {}
    stack = []
    caches = pc.own_folders()  # read by before.py, not as projects
    elsewhere = set(caches) | {os.path.realpath(p) for p in caches}
    for r in roots:
        r = os.path.abspath(r)
        if os.path.isfile(r):
            _file(pc, m, os.path.dirname(r), os.path.basename(r))
        elif os.path.isdir(r):
            stack.append(r)
            try:
                drives[r] = os.stat(r).st_dev
            except OSError:
                pass
    # Windows gives every disk its own letter, and Python doesn't say there which disk a folder is on.
    home_drive = drives.get(pc.home) if whole_home and os.name != "nt" else None
    in_real_home = os.path.realpath(pc.home).lower() + os.sep
    linked: List[str] = []
    last = time.monotonic()
    while stack:
        folder = stack.pop()
        if not m.once(folder):
            continue
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            m.unreadable.append(folder)
            continue
        if time.monotonic() - last > 0.2:
            last = time.monotonic()
            tell(f"looking for projects ({len(m.projects)} found)")
        names = {e.name for e in entries}
        if ".git" in names:
            m.repos.append(folder)
            m.projects.add(folder)
        in_home = whole_home and folder == pc.home
        for e in entries:
            name = e.name
            try:
                if is_link(e):
                    # A shortcut in the home folder, such as ~/code -> /data/code, is a place people work.
                    if in_home and e.is_dir() and name not in SKIP | SKIP_IN_HOME:
                        target = os.path.realpath(e.path)
                        if not e.is_symlink() and target.lower().startswith(in_real_home):
                            continue  # one of those old junctions. The real folder has its own turn.
                        stack.append(target)
                        linked.append(target + os.sep)
                    continue
                is_dir = e.is_dir(follow_symlinks=False)
                if not is_dir and not e.is_file(follow_symlinks=False):
                    continue  # a pipe or a device: opening one could wait forever
            except OSError:
                continue
            if not is_dir:
                if name.startswith(".env") and (name == ".env" or name.startswith(".env.")) \
                        and not name.endswith((".example", ".sample", ".template", ".dist")):
                    m.env_files += 1
                _file(pc, m, folder, name)
                continue
            if name == "node_modules":
                node_modules(m, e.path)
                m.projects.add(folder)
            elif name in ("site-packages", "dist-packages"):
                python_packages(m, e.path)
            elif name == "skills":
                _skills(m, e.path)
                stack.append(e.path)
            elif name in SKIP or (in_home and name in SKIP_IN_HOME) or name.endswith((".app", ".photoslibrary")):
                continue
            elif (name == "target" and "Cargo.toml" in names) or (name, os.path.basename(folder)) in SKIP_PAIRS \
                    or (elsewhere and e.path in elsewhere):
                continue
            else:
                if name in (".claude", ".vscode", ".github", ".cursor"):
                    m.projects.add(folder)
                if name == ".yarn":
                    _yarn_project_cache(m, os.path.join(e.path, "cache"))
                if home_drive is not None and not e.path.startswith(tuple(linked)):
                    try:
                        if e.stat(follow_symlinks=False).st_dev != home_drive:
                            m.other_disks.append(e.path)
                            continue
                    except OSError:
                        continue
                stack.append(e.path)


def _file(pc: Computer, m: Machine, folder: str, name: str) -> None:
    if locks.is_lockfile(name):
        path = os.path.join(folder, name)
        m.lockfiles.append(path)
        m.projects.add(folder)
        read_lockfile(m, path, name, LISTED)
    elif name == ".npmrc":
        m.npmrcs.append(os.path.join(folder, name))
    elif name in ("skills-lock.json", ".skill-lock.json"):
        m.skill_locks.append(os.path.join(folder, name))
    elif name == "bun.lockb" and "bun.lock" not in os.listdir(folder):
        m.projects.add(folder)
        m.unfinished.append(f"{pc.show(os.path.join(folder, name))} is in Bun's old binary format. "
                            "Turn it into text with: bun install --save-text-lockfile")


def read_lockfile(m: Machine, path: str, name: str, kind: str, how: str = "") -> None:
    try:
        when = os.path.getmtime(path) if kind == INSTALLED else None
        for f in locks.read_file(path, name):
            m.inv.add(f.eco, f.name, f.version, Evidence(kind, path, when, None, how, private_host(f.host)))
    except OSError:
        m.unreadable.append(path)


# ------------------------------------------------------------------ npm, pnpm, yarn and bun

def node_modules(m: Machine, folder: str) -> None:
    """Each package manager leaves a full list in node_modules. Without one, read every package.json."""
    if not m.once(folder):
        return
    listed = False
    hidden = os.path.join(folder, ".package-lock.json")
    if os.path.isfile(hidden):
        read_lockfile(m, hidden, ".package-lock.json", INSTALLED)
        listed = True
    pnpm = os.path.join(folder, ".pnpm")
    if os.path.isdir(pnpm):
        _pnpm_folder(m, pnpm)
        listed = True
    if not listed:
        _package_folders(m, folder, 0)


def _pnpm_folder(m: Machine, pnpm: str) -> None:
    current = set()
    lock = os.path.join(pnpm, "lock.yaml")
    try:
        for f in locks.read_file(lock, "lock.yaml"):
            current.add((f.name, f.version))
            m.inv.add("npm", f.name, f.version,
                      Evidence(INSTALLED, lock, os.path.getmtime(lock), None, "", private_host(f.host)))
    except OSError:
        pass
    try:
        with os.scandir(pnpm) as it:
            for e in it:
                hit = from_name_at_version(e.name)
                if hit and hit not in current and e.is_dir(follow_symlinks=False):
                    m.inv.add("npm", hit[0], hit[1], Evidence(KEPT if current else INSTALLED, e.path,
                                                              e.stat(follow_symlinks=False).st_mtime))
    except OSError:
        m.unreadable.append(pnpm)


def _package_folders(m: Machine, folder: str, depth: int) -> None:
    if depth > 12:
        return
    try:
        with os.scandir(folder) as it:
            entries = [e for e in it if not e.name.startswith(".")]
    except OSError:
        m.unreadable.append(folder)
        return
    for e in entries:
        try:
            if is_link(e) or not e.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        if e.name.startswith("@"):
            _package_folders(m, e.path, depth)
            continue
        info = small_json(os.path.join(e.path, "package.json"))
        name, version = info.get("name"), info.get("version")
        if isinstance(name, str) and isinstance(version, str):
            url = info.get("_resolved") if isinstance(info.get("_resolved"), str) else ""
            host = re.match(r"https?://([^/:]+)", url or "")
            m.inv.add("npm", name, version, Evidence(INSTALLED, e.path, _mtime(e.path), None, "",
                                                     private_host(host.group(1).lower() if host else "")))
        inner = os.path.join(e.path, "node_modules")
        if os.path.isdir(inner):
            _package_folders(m, inner, depth + 1)


def _yarn_project_cache(m: Machine, cache: str) -> None:
    if os.path.isdir(cache):
        for name, version, path in yarn_zip_names(cache):
            m.inv.add("npm", name, version, Evidence(DOWNLOADED, path, _mtime(path), None, "yarn cache"),
                      slug=name.startswith("@"))


def yarn_zip_names(folder: str):
    """'axios-npm-1.14.1-7cad05c55e-10c0.zip' -> axios 1.14.1. A scope loses its slash: '@babel-core'."""
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for fn in names:
        r = re.match(r"^(@?[^@]+?)-npm-(\d.*)-[0-9a-f]{10}(?:-[0-9a-z]+)?\.zip$", fn)
        if r:
            yield r.group(1), r.group(2), os.path.join(folder, fn)


# ------------------------------------------------------------------ Python

def python_packages(m: Machine, folder: str) -> None:
    if not m.once(folder):
        return
    m.site_packages.append(folder)
    try:
        with os.scandir(folder) as it:
            for e in it:
                if not e.name.endswith((".dist-info", ".egg-info")):
                    continue
                hit = from_folder(e.name)
                if not hit:
                    continue
                if e.name.endswith(".dist-info") and _is_local(os.path.join(e.path, "direct_url.json")):
                    continue
                m.inv.add("pypi", hit[0], hit[1], Evidence(INSTALLED, e.path, _mtime(e.path)))
    except OSError:
        m.unreadable.append(folder)


def _is_local(path: str) -> bool:
    """Installed from a folder on this computer, so it's the person's own project."""
    return str(small_json(path).get("url", "")).startswith("file:")


# ------------------------------------------------------------------ editor extensions

class Extension(NamedTuple):
    id: str
    version: str
    editor: str
    shop: str
    path: str
    when: Optional[float]
    past: bool = False


def extensions(pc: Computer, m: Machine) -> None:
    for editor, dot, shop, settings in pc.EDITORS:
        folder = pc.under_home(dot, "extensions")
        if os.path.isdir(folder):
            gone = {k for k, v in small_json(os.path.join(folder, ".obsolete")).items() if v}
            for name in sorted(_listdir(folder)):
                path = os.path.join(folder, name)
                info = small_json(os.path.join(path, "package.json"), 4 * 1024 * 1024)
                pub, short, version = info.get("publisher"), info.get("name"), info.get("version")
                if all(isinstance(x, str) for x in (pub, short, version)):
                    m.extensions.append(Extension(f"{pub}.{short}".lower(), version, editor, shop, path,
                                                  _mtime(path), name in gone))
        base = pc.editor_settings(settings)
        if base:
            _extension_history(m, base, editor, shop)


_EXT = re.compile(r"([a-z0-9][\w-]*\.[a-z0-9][\w.-]*?)-(\d+\.\d+\.\d+)(?=$|[-/\\\s'\"),:;]|\.vsix)", re.I)


def _extension_history(m: Machine, base: str, editor: str, shop: str) -> None:
    """Editors keep recent downloads and the logs of recent updates, so a bad version leaves a trace."""
    cache = os.path.join(base, "CachedExtensionVSIXs")
    for name in _listdir(cache):
        r = _EXT.match(name)
        if r:
            path = os.path.join(cache, name)
            m.extensions.append(Extension(r.group(1).lower(), r.group(2), editor, shop, path, _mtime(path), True))
    logs = os.path.join(base, "logs")
    for run in sorted(_listdir(logs))[-30:]:
        for fn in ("sharedprocess.log", "main.log"):
            path = os.path.join(logs, run, fn)
            try:
                if os.path.getsize(path) > 20 * 1024 * 1024:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            seen = set()
            for line in text.splitlines():
                if "xtract" not in line and "nstall" not in line and "enamed" not in line:
                    continue
                for r in _EXT.finditer(line):
                    key = (r.group(1).lower(), r.group(2))
                    if key not in seen:
                        seen.add(key)
                        m.extensions.append(Extension(key[0], key[1], editor, shop, path, _mtime(path), True))


# ------------------------------------------------------------------ AI skills

def _skills(m: Machine, folder: str) -> None:
    for name in _listdir(folder):
        path = os.path.join(folder, name)
        if os.path.isfile(os.path.join(path, "SKILL.md")) and m.once(path + os.sep + "SKILL.md"):
            m.skills.append(path)


# ------------------------------------------------------------------ small helpers

def small_json(path: str, limit: int = 1024 * 1024) -> dict:
    try:
        if os.path.getsize(path) > limit:
            return {}
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _listdir(path: str) -> List[str]:
    try:
        return os.listdir(path)
    except OSError:
        return []


def _mtime(path: str) -> Optional[float]:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def installed_everywhere(pc: Computer, m: Machine) -> None:
    """Packages installed for the whole computer instead of one project."""
    for folder in pc.global_node_modules():
        node_modules(m, folder)
    for folder in pc.site_packages() + [p for p in sys.path if p.endswith(("site-packages", "dist-packages"))
                                        and not pc.root and os.path.isdir(p)]:
        python_packages(m, folder)

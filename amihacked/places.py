"""Where package managers, editors and AI agents keep things, on Mac, Linux and Windows."""

import glob
import os
import re
import sys
import tempfile
from typing import Iterable, List, Optional

from .names import PUBLIC_HOSTS


class Computer:
    """The computer being checked. Tests build a pretend one in a temporary folder."""

    def __init__(self, home: Optional[str] = None, env: Optional[dict] = None, system: Optional[str] = None,
                 root: str = "", tmp: Optional[List[str]] = None):
        self.env = dict(os.environ) if env is None else env
        self.home = os.path.abspath(home or os.path.expanduser("~"))
        self.system = system or {"darwin": "mac", "win32": "windows"}.get(sys.platform, "linux")
        self.root = root  # put in front of /usr, /opt and so on, only used by tests
        if tmp is None:
            tmp = [tempfile.gettempdir()]
            if self.system != "windows":
                tmp += [self.root + "/tmp", self.root + "/var/tmp"]
        self.tmp = unique(tmp)

    # -------------------------------------------------------------- basic folders

    def under_home(self, *parts: str) -> str:
        return os.path.join(self.home, *parts)

    @property
    def appdata(self) -> str:
        return self.env.get("APPDATA") or self.under_home("AppData", "Roaming")

    @property
    def localappdata(self) -> str:
        return self.env.get("LOCALAPPDATA") or self.under_home("AppData", "Local")

    @property
    def cache_home(self) -> str:
        if self.env.get("XDG_CACHE_HOME"):
            return self.env["XDG_CACHE_HOME"]
        return {"mac": self.under_home("Library", "Caches"), "windows": self.localappdata}.get(
            self.system, self.under_home(".cache"))

    @property
    def data_home(self) -> str:
        return self.env.get("XDG_DATA_HOME") or self.under_home(".local", "share")

    def show(self, path: str) -> str:
        """Shorten the home folder to ~ and drop anything that could play tricks on the terminal."""
        if path == self.home or path.startswith(self.home + os.sep):
            path = "~" + path[len(self.home):]
        elif self.root and path.startswith(self.root):
            path = path[len(self.root):]
        return clean_text(path)

    def expand(self, pattern: str) -> List[str]:
        """'~/x', '$TMP/x' or '%APPDATA%/x' -> the real places on this computer that exist."""
        if pattern.startswith("$TMP/"):
            starts = [os.path.join(t, pattern[5:]) for t in self.tmp]
        elif pattern.startswith("~/"):
            starts = [self.under_home(*pattern[2:].split("/"))]
        elif pattern.startswith("%"):
            if self.system != "windows":
                return []
            name, _, rest = pattern[1:].partition("%/")
            base = {"APPDATA": self.appdata, "LOCALAPPDATA": self.localappdata,
                    "PROGRAMDATA": self.env.get("PROGRAMDATA") or "C:\\ProgramData"}.get(name)
            starts = [os.path.join(base, *rest.split("/"))] if base else []
        else:
            if self.system == "windows":
                return []
            starts = [self.root + pattern]
        out = []
        for s in starts:
            if any(c in pattern for c in "*?["):
                out += sorted(glob.glob(s))
            elif os.path.lexists(s):
                out.append(s)
        return unique(out)

    # -------------------------------------------------------------- package managers

    def on_path(self, name: str) -> str:
        """Where a program lives, without running it."""
        for folder in (self.env.get("PATH") or "").split(os.pathsep):
            p = os.path.join(folder, name + (".exe" if self.system == "windows" else ""))
            if folder and os.path.isabs(folder) and os.path.isfile(p):
                return os.path.realpath(p)
        return ""

    def _npmrc(self, key: str) -> List[str]:
        """A folder set in npm's settings files, such as cache=, prefix= or store-dir=."""
        r = self.root
        files = [self.env.get("NPM_CONFIG_USERCONFIG") or self.under_home(".npmrc")]
        node = "" if self.root else self.on_path("node")
        if node:
            files += [os.path.join(os.path.dirname(os.path.dirname(node)), "etc", "npmrc"),
                      os.path.join(os.path.dirname(node), "etc", "npmrc")]
        files += [r + "/etc/npmrc", r + "/usr/etc/npmrc", r + "/usr/local/etc/npmrc", r + "/opt/homebrew/etc/npmrc"]
        out = []
        for path in unique(files):
            try:
                with open(path, encoding="utf-8") as fh:
                    for line in fh:
                        k, eq, v = line.partition("=")
                        if eq and k.strip().lower() == key:
                            v = v.strip().strip("\"'").replace("${HOME}", self.home)
                            out.append(self.home + v[1:] if v[:2] in ("~/", "~\\") else v)
            except (OSError, UnicodeDecodeError):
                pass
        return out

    def private_scopes(self, extra: Iterable[str] = ()) -> dict:
        """{'@acme': 'npm.acme.dev'}: scopes that npm's settings send to a company registry."""
        out = {}
        for path in unique([self.env.get("NPM_CONFIG_USERCONFIG") or self.under_home(".npmrc"), *extra]):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        m = re.match(r"\s*(@[\w.-]+):registry\s*=\s*[\"']?https?://([^/:\s\"']+)", line)
                        if m and m.group(2).lower() not in PUBLIC_HOSTS:
                            out[m.group(1)] = m.group(2).lower()
            except OSError:
                pass
        return out

    def private_python_index(self) -> str:
        """The host of a company index in pip's or uv's settings, or ''."""
        text = " ".join(self.env.get(k, "") for k in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL",
                                                      "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"))
        for path in (self.env.get("PIP_CONFIG_FILE") or "", self.under_home(".config", "pip", "pip.conf"),
                     self.under_home(".pip", "pip.conf"), self.root + "/etc/pip.conf",
                     self.under_home("Library", "Application Support", "pip", "pip.conf"),
                     os.path.join(self.appdata, "pip", "pip.ini"), self.under_home(".config", "uv", "uv.toml")):
            try:
                if path and os.path.isfile(path):
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text += " " + " ".join(ln for ln in fh if "index" in ln or "url" in ln)
            except OSError:
                pass
        hosts = [h.lower() for h in re.findall(r"https?://(?:[^@/\s]*@)?([^/:\s\"']+)", text)]
        return next((h for h in hosts if h not in PUBLIC_HOSTS and h != "test.pypi.org"), "")

    def npm_caches(self) -> List[str]:
        return unique([self.env.get("npm_config_cache") or self.env.get("NPM_CONFIG_CACHE") or "",
                       *self._npmrc("cache"), self.under_home(".npm"), os.path.join(self.localappdata, "npm-cache"),
                       os.path.join(self.appdata, "npm-cache")])

    def yarn_caches(self) -> List[str]:
        return self._glob([self.env.get("YARN_CACHE_FOLDER") or "", os.path.join(self.cache_home, "yarn"),
                           self.under_home(".cache", "yarn"), self.under_home("Library", "Caches", "Yarn"),
                           os.path.join(self.localappdata, "Yarn", "Cache"),
                           self.under_home(".yarn", "berry", "cache"),
                           os.path.join(self.localappdata, "Yarn", "Berry", "cache"),
                           self.root + "/usr/local/share/.cache/yarn"])

    def pnpm_stores(self) -> List[str]:
        bases = [*self._npmrc("store-dir"), os.path.join(self.data_home, "pnpm", "store"),
                 self.under_home("Library", "pnpm", "store"), os.path.join(self.localappdata, "pnpm", "store"),
                 self.under_home(".pnpm-store")]
        if self.env.get("PNPM_HOME"):
            bases.append(os.path.join(self.env["PNPM_HOME"], "store"))
        if self.system == "windows" and not self.root:  # one store per drive
            bases += [f"{d}:\\.pnpm-store" for d in "CDEFGHIJKLMNOPQRSTUVWXYZ"]
        return self._glob([os.path.join(b, "v*") for b in bases if b])

    def bun_caches(self) -> List[str]:
        return unique([self.env.get("BUN_INSTALL_CACHE_DIR") or "",
                       os.path.join(self.env.get("BUN_INSTALL") or self.under_home(".bun"), "install", "cache"),
                       self.under_home(".bun", "install", "cache")])

    def pip_caches(self) -> List[str]:
        return unique([self.env.get("PIP_CACHE_DIR") or "", os.path.join(self.cache_home, "pip"),
                       self.under_home(".cache", "pip"), os.path.join(self.localappdata, "pip", "cache")])

    def uv_caches(self) -> List[str]:
        return unique([self.env.get("UV_CACHE_DIR") or "", os.path.join(self.cache_home, "uv"),
                       self.under_home(".cache", "uv"), os.path.join(self.localappdata, "uv", "cache")])

    def wheel_folders(self) -> List[str]:
        """Tools that keep downloaded Python files under their own names."""
        return unique([os.path.join(self.cache_home, "pypoetry", "artifacts"),
                       self.under_home(".cache", "pypoetry", "artifacts"),
                       os.path.join(self.localappdata, "pypoetry", "Cache", "artifacts"),
                       os.path.join(self.cache_home, "pipenv"), os.path.join(self.cache_home, "pdm", "packages"),
                       os.path.join(self.localappdata, "pdm", "pdm", "Cache", "packages")])

    def cargo_home(self) -> str:
        return self.env.get("CARGO_HOME") or self.under_home(".cargo")

    def go_caches(self) -> List[str]:
        first = (self.env.get("GOPATH") or self.under_home("go")).split(os.pathsep)[0]
        return unique([self.env.get("GOMODCACHE") or "", os.path.join(first, "pkg", "mod")])

    def nuget_folders(self) -> List[str]:
        return unique([self.env.get("NUGET_PACKAGES") or "", self.under_home(".nuget", "packages")])

    def gem_folders(self) -> List[str]:
        r = self.root
        return self._glob([self.under_home(".gem", "ruby", "*"), self.under_home(".local", "share", "gem", "ruby", "*"),
                           self.under_home(".rbenv", "versions", "*", "lib", "ruby", "gems", "*"),
                           self.under_home(".rvm", "gems", "*"),
                           self.under_home(".asdf", "installs", "ruby", "*", "lib", "ruby", "gems", "*"),
                           self.under_home(".local", "share", "mise", "installs", "ruby", "*", "lib", "ruby", "gems", "*"),
                           self.under_home("scoop", "persist", "ruby", "gems"),
                           r + "/var/lib/gems/*", r + "/usr/lib/ruby/gems/*", r + "/usr/local/lib/ruby/gems/*",
                           r + "/opt/homebrew/lib/ruby/gems/*", r + "/Library/Ruby/Gems/*",
                           r + "/opt/rbenv/versions/*/lib/ruby/gems/*", "C:\\Ruby*\\lib\\ruby\\gems\\*"])

    def own_folders(self) -> List[str]:
        """Every cache above. They hold packages, but they are nobody's project."""
        return (self.npm_caches() + self.yarn_caches() + self.pnpm_stores() + self.bun_caches() + self.pip_caches()
                + self.uv_caches() + self.wheel_folders() + self.go_caches() + self.nuget_folders() + [self.cargo_home()])

    # -------------------------------------------------------------- installed for every project

    def global_node_modules(self) -> List[str]:
        h, r = self.under_home, self.root
        out = [h(".nvm", "versions", "node", "*", "lib", "node_modules"),
               h(".local", "share", "fnm", "node-versions", "*", "installation", "lib", "node_modules"),
               h("Library", "Application Support", "fnm", "node-versions", "*", "installation", "lib", "node_modules"),
               h(".volta", "tools", "image", "node", "*", "lib", "node_modules"),
               h(".volta", "tools", "image", "packages", "*", "lib", "node_modules"),
               h(".asdf", "installs", "nodejs", "*", "lib", "node_modules"),
               h(".local", "share", "mise", "installs", "node", "*", "lib", "node_modules"),
               h(".npm-global", "lib", "node_modules"), h(".npm-packages", "lib", "node_modules"),
               h(".bun", "install", "global", "node_modules"),
               os.path.join(self.data_home, "pnpm", "global", "*", "node_modules"),
               h("Library", "pnpm", "global", "*", "node_modules"),
               h(".config", "yarn", "global", "node_modules"),
               r + "/usr/lib/node_modules", r + "/usr/local/lib/node_modules", r + "/opt/homebrew/lib/node_modules",
               r + "/opt/node*/lib/node_modules"]
        if self.system == "windows":
            out += [os.path.join(self.appdata, "npm", "node_modules"),
                    os.path.join(self.localappdata, "pnpm", "global", "*", "node_modules"),
                    os.path.join(self.localappdata, "Yarn", "Data", "global", "node_modules"),
                    os.path.join(self.appdata, "nvm", "*", "node_modules"),
                    "C:\\Program Files\\nodejs\\node_modules"]
        for prefix in [self.env.get("npm_config_prefix") or self.env.get("NPM_CONFIG_PREFIX") or ""] + self._npmrc("prefix"):
            if prefix:
                out += [os.path.join(prefix, "lib", "node_modules"), os.path.join(prefix, "node_modules")]
        node = self.on_path("node")
        if node and not self.root:
            top = os.path.dirname(os.path.dirname(node))
            out += [os.path.join(top, "lib", "node_modules"), os.path.join(os.path.dirname(node), "node_modules")]
        for cache in self.npm_caches():
            out.append(os.path.join(cache, "_npx", "*", "node_modules"))
        return self._glob(out)

    def site_packages(self) -> List[str]:
        h, r = self.under_home, self.root
        out = []
        for base in (r + "/usr", r + "/usr/local", r + "/opt/homebrew", h(".local"), h("miniconda3"), h("anaconda3"),
                     h("miniforge3"), h("mambaforge"), r + "/opt/conda", h(".pyenv", "versions", "*"),
                     h(".asdf", "installs", "python", "*"), h(".local", "share", "mise", "installs", "python", "*"),
                     h(".local", "share", "uv", "python", "*"), h(".local", "share", "uv", "tools", "*"),
                     h(".local", "share", "pipx", "venvs", "*"), h(".local", "pipx", "venvs", "*"),
                     h("Library", "Application Support", "pipx", "venvs", "*"),
                     r + "/Library/Frameworks/Python.framework/Versions/*", h("miniconda3", "envs", "*"),
                     h("anaconda3", "envs", "*"), h("miniforge3", "envs", "*"), h(".conda", "envs", "*")):
            out += [os.path.join(base, "lib", "python3*", "site-packages"),
                    os.path.join(base, "lib", "python3*", "dist-packages")]
        out += [r + "/usr/lib/python3/dist-packages", h("Library", "Python", "*", "lib", "python", "site-packages")]
        if self.system == "windows":
            for base in (os.path.join(self.localappdata, "Programs", "Python", "Python*"),
                         os.path.join(self.appdata, "uv", "tools", "*"), os.path.join(self.appdata, "uv", "python", "*"),
                         h("pipx", "venvs", "*"), os.path.join(self.localappdata, "pipx", "pipx", "venvs", "*"),
                         h(".pyenv", "pyenv-win", "versions", "*"), h("miniconda3"), h("anaconda3"),
                         h("miniconda3", "envs", "*"), h("anaconda3", "envs", "*"), "C:\\Python3*",
                         "C:\\Program Files\\Python3*"):
                out.append(os.path.join(base, "Lib", "site-packages"))
            out.append(os.path.join(self.appdata, "Python", "Python*", "site-packages"))
        return self._glob(out)

    # -------------------------------------------------------------- editors and AI agents

    EDITORS = [  # name, extensions folder, the store it installs from, settings folder
        ("VS Code", ".vscode", "vscode", "Code"), ("VS Code Insiders", ".vscode-insiders", "vscode", "Code - Insiders"),
        ("VS Code Server", ".vscode-server", "vscode", ""), ("VSCodium", ".vscode-oss", "open-vsx", "VSCodium"),
        ("Cursor", ".cursor", "cursor", "Cursor"), ("Cursor Server", ".cursor-server", "cursor", ""),
        ("Windsurf", ".windsurf", "open-vsx", "Windsurf"), ("Windsurf Server", ".windsurf-server", "open-vsx", ""),
        ("Trae", ".trae", "open-vsx", "Trae"), ("Kiro", ".kiro", "open-vsx", "Kiro"),
        ("Positron", ".positron", "open-vsx", "Positron"), ("Antigravity", ".antigravity", "open-vsx", "Antigravity")]

    def editor_settings(self, folder: str) -> str:
        if not folder:
            return ""
        base = {"mac": self.under_home("Library", "Application Support"), "windows": self.appdata}.get(
            self.system, self.env.get("XDG_CONFIG_HOME") or self.under_home(".config"))
        return os.path.join(base, folder)

    def _glob(self, patterns: Iterable[str]) -> List[str]:
        out = []
        for p in patterns:
            if not p:
                continue
            if any(c in p for c in "*?["):
                out += sorted(glob.glob(p))
            else:
                out.append(p)
        return unique(p for p in out if os.path.isdir(p))


def unique(paths: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for p in paths:
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                out.append(p)
    return out


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def clean_text(text: str, limit: int = 300) -> str:
    """Names and paths come from strangers' files. Never let them move the cursor or hide text."""
    text = _CONTROL.sub("?", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"

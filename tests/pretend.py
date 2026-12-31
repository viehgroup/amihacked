"""Build a pretend computer in a temporary folder. Everything here is harmless text.

The file names, layouts and version numbers are the real ones, so the checks can be tested
without going near the real malware.
"""

import json
import os
import subprocess
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from amihacked.places import Computer  # noqa: E402

GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.com"}


class Pretend:
    def __init__(self, top: str, system: str = "linux"):
        self.top = top
        self.home = os.path.join(top, "home", "sam")
        self.root = os.path.join(top, "root")
        self.tmp = os.path.join(top, "tmp")
        for d in (self.home, self.root, self.tmp):
            os.makedirs(d, exist_ok=True)
        env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
        if system == "windows":
            env.update(APPDATA=self.at("AppData", "Roaming"), LOCALAPPDATA=self.at("AppData", "Local"),
                       PROGRAMDATA=os.path.join(top, "ProgramData"))
        self.pc = Computer(home=self.home, env=env, system=system, root=self.root, tmp=[self.tmp])

    def at(self, *parts: str) -> str:
        return os.path.join(self.home, *parts)

    def write(self, path: str, text: str = "harmless test file\n", when: float = 0) -> str:
        path = path if os.path.isabs(path) else self.at(*path.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        if when:
            os.utime(path, (when, when))
        return path

    # ---------------------------------------------------------- package managers

    def npm_cache(self, name: str, version: str, when: float, host: str = "registry.npmjs.org") -> str:
        base = name.rsplit("/", 1)[-1]
        url = f"https://{host}/{name}/-/{base}-{version}.tgz"
        key = "make-fetch-happen:request-cache:" + url
        entry = {"key": key, "integrity": "sha512-AAAA", "time": int(when * 1000), "size": 1,
                 "metadata": {"url": url}}
        n = abs(hash(key)) % 65536
        return self.write(f".npm/_cacache/index-v5/{n >> 8:02x}/{n & 255:02x}/{abs(hash(url)):x}",
                          "\n" + "0" * 40 + "\t" + json.dumps(entry))

    def npm_log(self, stamp: str, lines) -> str:
        text = "".join(f"{i} {ln}\n" for i, ln in enumerate(lines))
        return self.write(f".npm/_logs/{stamp}-debug-0.log", text)

    def installed_npm(self, project: str, packages: dict, host: str = "registry.npmjs.org") -> None:
        rows = {}
        for name, version in packages.items():
            base = name.rsplit("/", 1)[-1]
            rows[f"node_modules/{name}"] = {"version": version,
                                            "resolved": f"https://{host}/{name}/-/{base}-{version}.tgz"}
            self.write(f"{project}/node_modules/{name}/package.json", json.dumps({"name": name, "version": version}))
        self.write(f"{project}/node_modules/.package-lock.json", json.dumps({"lockfileVersion": 3, "packages": rows}, indent=2))

    def package_lock(self, packages: dict) -> str:
        rows = {"": {"name": "demo", "version": "1.0.0"}}
        for name, version in packages.items():
            base = name.rsplit("/", 1)[-1]
            rows[f"node_modules/{name}"] = {
                "version": version, "resolved": f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"}
        return json.dumps({"name": "demo", "lockfileVersion": 3, "packages": rows}, indent=2) + "\n"

    def installed_python(self, site: str, packages: dict) -> str:
        for name, version in packages.items():
            self.write(f"{site}/{name.replace('-', '_')}-{version}.dist-info/METADATA",
                       f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        return self.at(*site.split("/"))

    def pip_cache(self, name: str, version: str, when: float) -> str:
        path = self.at(".cache", "pip", "http-v2", "a", "b", "c", "d", "e", f"abcde{abs(hash(name + version)):x}.body")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with zipfile.ZipFile(path, "w") as z:
            z.writestr(f"{name}/__init__.py", "# harmless\n")
            z.writestr(f"{name}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\n")
        os.utime(path, (when, when))
        return path

    # ---------------------------------------------------------- git

    def git(self, repo: str, *args: str, when: float = 0) -> None:
        settings = os.path.join(self.top, "gitconfig")  # empty, so this computer's own settings don't matter
        open(settings, "a", encoding="utf-8").close()
        env = dict(os.environ, GIT_CONFIG_GLOBAL=settings, **GIT_ENV)
        if when:
            env.update(GIT_AUTHOR_DATE=f"{int(when)} +0000", GIT_COMMITTER_DATE=f"{int(when)} +0000")
        subprocess.run(["git", "-C", repo, *args], check=True, env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    def commit(self, project: str, files: dict, when: float, message: str = "update") -> None:
        repo = self.at(*project.split("/"))
        os.makedirs(repo, exist_ok=True)
        if not os.path.isdir(os.path.join(repo, ".git")):
            self.git(repo, "init", "-q", "-b", "main")
        for name, text in files.items():
            self.write(f"{project}/{name}", text)
        self.git(repo, "add", "-A", when=when)
        self.git(repo, "commit", "-q", "-m", message, when=when)

    # ---------------------------------------------------------- editors

    def extension(self, ext_id: str, version: str, editor: str = ".vscode") -> str:
        publisher, name = ext_id.split(".", 1)
        self.write(f"{editor}/extensions/{ext_id}-{version}/package.json",
                   json.dumps({"publisher": publisher, "name": name, "version": version}))
        return self.at(editor, "extensions", f"{ext_id}-{version}")

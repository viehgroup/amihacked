"""The real thing, without the malware.

Real package managers install a harmless old version, then update it. A test list says the old
version is bad. amihacked has to find it from what each package manager remembers.

    python tests/live.py                    # uses whichever tools are installed
    python tests/live.py --need npm,pip     # fail if one of these is missing
    python tests/live.py --here             # check this whole computer, which has to be a clean one
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

BAD = {"npm": ("is-number", "6.0.0", "7.0.0"), "pypi": ("six", "1.15.0", "1.17.0"),
       "crates": ("cfg-if", "1.0.0", "1.0.1"), "rubygems": ("rake", "13.1.0", "13.2.1"),
       "go": ("github.com/google/uuid", "v1.5.0", "v1.6.0")}


def test_lists(folder: str) -> str:
    os.makedirs(folder)
    files = {f"{e}.tsv": "" for e in ("npm", "pypi", "rubygems", "nuget", "crates", "go", "packagist", "extensions", "leftovers")}
    for eco, (name, version, _) in BAD.items():
        files[f"{eco}.tsv"] = f"{name}\t{version}\tMAL-0000-1\t2026-01-01\n"
    files["attacks.json"] = "[]\n"
    for name, text in files.items():
        with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    with open(os.path.join(folder, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump({"built": "2026-01-01T00:00:00Z", "counts": {f[:-4]: 1 for f in files if f.endswith(".tsv")},
                   "sha256": {n: hashlib.sha256(t.encode()).hexdigest() for n, t in files.items()}}, fh)
    return folder


class Lab:
    def __init__(self, top: str):
        self.top, self.home = top, os.path.join(top, "home")
        os.makedirs(self.home)
        drop = ("npm_config_", "PIP_", "UV_", "YARN_", "PNPM_", "BUN_INSTALL", "GEM_", "XDG_", "GOPATH", "GOMODCACHE",
                "NPM_CONFIG_", "VIRTUAL_ENV", "PYTHONPATH", "GOFLAGS")
        keep = ("PIP_CERT", "UV_NATIVE_TLS", "npm_config_noproxy", "npm_config_https_proxy", "npm_config_proxy")
        self.env = {k: v for k, v in os.environ.items() if k in keep or not k.startswith(drop)}
        self.env.update(HOME=self.home, USERPROFILE=self.home, PIP_CONFIG_FILE=os.devnull, CI="1",
                        npm_config_update_notifier="false", YARN_ENABLE_TELEMETRY="0", GOFLAGS="-mod=mod",
                        CARGO_HOME=os.path.join(self.home, ".cargo"), DO_NOT_TRACK="1")
        if os.environ.get("RUSTUP_HOME") is None and os.path.isdir(os.path.expanduser("~/.rustup")):
            self.env["RUSTUP_HOME"] = os.path.expanduser("~/.rustup")
        # Some images set these folders for the whole computer. Bring them back into the test folder.
        if os.environ.get("AMIHACKED_LIVE_CACHES"):
            self.env.update(npm_config_cache=os.path.join(self.home, ".npm"), YARN_CACHE_FOLDER=os.path.join(self.home, ".yc"))
        if sys.platform == "win32":
            self.env.update(APPDATA=os.path.join(self.home, "AppData", "Roaming"),
                            LOCALAPPDATA=os.path.join(self.home, "AppData", "Local"))
            for k in ("APPDATA", "LOCALAPPDATA"):
                os.makedirs(self.env[k])

    def run(self, folder: str, *cmd: str) -> None:
        exe = shutil.which(cmd[0]) or cmd[0]
        r = subprocess.run([exe, *cmd[1:]], cwd=folder, env=self.env, capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise RuntimeError(f"{' '.join(cmd)} failed: {(r.stderr or r.stdout).strip()[-400:]}")

    def ask(self, lists: str) -> dict:
        env = dict(self.env, PYTHONPATH=ROOT)
        r = subprocess.run([sys.executable, "-m", "amihacked", "--json", "--lists", lists], env=env, cwd=self.top,
                           capture_output=True, text=True, timeout=300, encoding="utf-8")
        if not r.stdout.startswith("{"):
            raise RuntimeError(f"amihacked said: {r.stderr[-600:]}")
        return json.loads(r.stdout)


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def js(lab: Lab, tool: str, *install: str) -> None:
    folder = os.path.join(lab.home, "code", tool)
    name, old, new = BAD["npm"]
    for version in (old, new):
        write(os.path.join(folder, "package.json"), json.dumps(
            {"name": "demo", "version": "1.0.0", "license": "MIT", "dependencies": {name: version}}))
        lab.run(folder, tool, *install)
    shutil.rmtree(folder)  # the project is long gone, only the memory is left


def with_npm(lab):
    js(lab, "npm", "install", "--no-audit", "--no-fund")


def with_npm_git(lab):
    """No cache at all, only the project's git history."""
    folder = os.path.join(lab.home, "code", "npm-git")
    name, old, new = BAD["npm"]
    ident = ["-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    os.makedirs(folder)
    lab.run(folder, "git", "init", "-q")
    write(os.path.join(folder, ".gitignore"), "node_modules\n")
    for version in (old, new):
        write(os.path.join(folder, "package.json"), json.dumps(
            {"name": "demo", "version": "1.0.0", "dependencies": {name: version}}))
        lab.run(folder, "npm", "install", "--no-audit", "--no-fund", "--package-lock-only")
        lab.run(folder, "git", "add", "-A")
        lab.run(folder, "git", *ident, "commit", "-q", "-m", version)
    shutil.rmtree(os.path.join(lab.home, ".npm"), ignore_errors=True)
    if sys.platform == "win32":
        shutil.rmtree(os.path.join(lab.env["LOCALAPPDATA"], "npm-cache"), ignore_errors=True)


def with_pnpm(lab):
    js(lab, "pnpm", "install", "--no-frozen-lockfile")


def with_yarn(lab):
    js(lab, "yarn", "install", "--non-interactive")


def with_bun(lab):
    js(lab, "bun", "install")


def venv(lab, name):
    folder = os.path.join(lab.home, "code", name)
    lab.run(lab.top, sys.executable, "-m", "venv", folder)
    return folder, os.path.join(folder, "Scripts" if os.name == "nt" else "bin", "python.exe" if os.name == "nt" else "python")


def with_pip(lab):
    name, old, new = BAD["pypi"]
    folder, py = venv(lab, "pip")
    for version in (old, new):
        lab.run(lab.top, py, "-m", "pip", "install", "-q", f"{name}=={version}")
    shutil.rmtree(folder)


def with_pip_source(lab):
    """The same, from a source archive instead of a wheel."""
    name, old, new = BAD["pypi"]
    folder, py = venv(lab, "pip-source")
    lab.run(lab.top, py, "-m", "pip", "download", "-q", "--no-deps", "--no-binary", ":all:", "-d",
            os.path.join(folder, "d"), f"{name}=={old}")
    shutil.rmtree(folder)


def with_uv(lab):
    name, old, new = BAD["pypi"]
    folder, py = venv(lab, "uv")
    for version in (old, new):
        lab.run(lab.top, "uv", "pip", "install", "-q", "--python", py, f"{name}=={version}")
    shutil.rmtree(folder)


def with_cargo(lab):
    name, old, new = BAD["crates"]
    folder = os.path.join(lab.home, "code", "cargo")
    for version in (old, new):
        write(os.path.join(folder, "Cargo.toml"),
              f'[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n{name} = "={version}"\n')
        write(os.path.join(folder, "src", "main.rs"), "fn main() {}\n")
        lab.run(folder, "cargo", "fetch", "-q")
    shutil.rmtree(folder)


def with_gem(lab):
    """An update keeps the old gem next to the new one. An uninstall wipes it, download included."""
    name, old, new = BAD["rubygems"]
    for version in (old, new):
        lab.run(lab.top, "gem", "install", "--user-install", "--no-document", "-q", name, "-v", version)


def with_go(lab):
    name, old, new = BAD["go"]
    folder = os.path.join(lab.home, "code", "go")
    write(os.path.join(folder, "main.go"), f'package main\n\nimport _ "{name}"\n\nfunc main() {{}}\n')
    write(os.path.join(folder, "go.mod"), "module demo\n\ngo 1.21\n")
    for version in (old, new):
        lab.run(folder, "go", "get", f"{name}@{version}")


TOOLS = [("npm", "npm", "npm", with_npm), ("npm, git history only", "npm", "npm", with_npm_git), ("pnpm", "pnpm", "npm", with_pnpm),
         ("yarn", "yarn", "npm", with_yarn), ("bun", "bun", "npm", with_bun), ("pip", "", "pypi", with_pip),
         ("pip, source archive", "", "pypi", with_pip_source), ("uv", "uv", "pypi", with_uv),
         ("cargo", "cargo", "crates", with_cargo), ("gem", "gem", "rubygems", with_gem), ("go", "go", "go", with_go)]


def inside(path: str, top: str) -> bool:
    return os.path.realpath(path).startswith(os.path.realpath(top) + os.sep)


def here() -> int:
    """The test machines have a lot of software and nothing bad: the check has to finish and stay quiet."""
    run = [sys.executable, "-m", "amihacked"]
    subprocess.run(run, cwd=ROOT, timeout=900)
    r = subprocess.run(run + ["--json"], cwd=ROOT, capture_output=True, text=True, timeout=900, encoding="utf-8")
    answer = json.loads(r.stdout)
    print(json.dumps({k: answer[k] for k in ("answer", "complete", "checked", "not_checked", "notes") if k in answer}, indent=1))
    return 0 if answer["answer"] == "no" and answer["complete"] else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--here", action="store_true", help="check this whole computer")
    ap.add_argument("--need", default="", help="tools that must be tested, separated by commas")
    ap.add_argument("--only", default="", help="test only these")
    args = ap.parse_args()
    if args.here:
        return here()
    need = {x for x in args.need.split(",") if x}
    only = {x for x in args.only.split(",") if x}
    failed = 0
    for label, exe, eco, setup in TOOLS:
        short = label.split(",")[0]
        if only and short not in only:
            continue
        if exe and not shutil.which(exe):
            failed += short in need
            print(f"{'MISSING' if short in need else 'skipped':8} {label}: {exe} is not installed")
            continue
        top = tempfile.mkdtemp(prefix="amihacked-live-")
        try:
            lab = Lab(top)
            setup(lab)
            answer = lab.ask(test_lists(os.path.join(top, "lists")))
            name, old, new = BAD[eco]
            found = {}
            for f in (f for c in answer["attacks_found"] for f in c["found"]):
                f["evidence"] = [e for e in f["evidence"] if inside(e["where"], top)]  # not this computer's own packages
                if f["evidence"]:
                    found[(f["name"], f["version"])] = f
            hit = found.get((name, old))
            extra = [k for k in found if k != (name, old)]
            if hit and not extra:
                e = hit["evidence"][0]
                print(f"{'ok':8} {label}: found {name} {old} from {e.get('how') or e['kind']}, {e.get('when', 'no date')}")
            else:
                failed += 1
                print(f"{'FAILED':8} {label}: found {found or 'nothing'}; answer {answer['answer']}; {answer['not_checked']}")
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            failed += short in need or not need
            print(f"{'FAILED':8} {label}: {e}")
        finally:
            shutil.rmtree(top, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

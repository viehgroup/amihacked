"""Keep amihacked's lists current.

    python tools/update_data.py                    # update amihacked/data in place
    python tools/update_data.py --check            # say what would change, write nothing
    python tools/update_data.py --source DIR.git   # use a clone you already have

Sources
  packages    github.com/ossf/malicious-packages (OpenSSF), one OSV record per bad package
  extensions  the same records, plus Microsoft's list of removed VS Code extensions
  attacks     attacks/*.json in this repo, reviewed by hand

The run stops with an error, and changes nothing, when a source looks wrong: a list that
suddenly shrinks, a record it can't read, or a popular package marked bad as a whole.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from amihacked.names import clean_name  # noqa: E402

DATA = os.path.join(ROOT, "amihacked", "data")
ATTACKS = os.path.join(ROOT, "attacks")
PACKAGES_REPO = "https://github.com/ossf/malicious-packages.git"
EXTENSIONS_URL = "https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md"

ECO = {"npm": "npm", "PyPI": "pypi", "RubyGems": "rubygems", "NuGet": "nuget", "crates.io": "crates",
       "Go": "go", "Packagist": "packagist"}
MINIMUM = {"npm": 70000, "pypi": 10000, "rubygems": 3500, "extensions": 1500}
MAX_SHRINK = 0.05
MAX_HELD = 10

# Spam that earned its author tea.xyz tokens. It floods the registry but doesn't hack anyone.
SPAM = re.compile(r"tea\.xyz")

# Records that would raise a false alarm. Each needs a reason.
SKIP = {
    ("npm", "fsevents"): "1.x downloaded a file from a storage bucket that a stranger controlled for some days "
                         "in April 2023. Old lockfiles still name 1.x, and the bucket is gone.",
    ("open-vsx", "checkmarx.ast-results"): "the record names every version; the two bad builds are in attacks/",
    ("open-vsx", "checkmarx.cx-dev-assist"): "the record names every version; the two bad builds are in attacks/",
}

EXT_REASONS = ("malware", "potentially malicious", "impersonation", "typo-squatting", "typosquatting",
               "spam", "untrustworthy", "expired domain")

# File names too common to mean anything without a matching hash.
COMMON_FILES = re.compile(
    r"^(?:index|main|config|setup|install|update|updater|installer|run|start|test|hello|loader|payload|script|"
    r"settings|package|mcp|requirements|runtime|xmrig|svchost|explorer|chrome|node|python\d?)"
    r"(?:\.[\w]+)?$", re.I)


class SourceError(Exception):
    """A source looks wrong, so nothing is published."""


# ------------------------------------------------------------------ OpenSSF records

def records(repo: str):
    """Yield every record under osv/malicious from a bare clone, without checking files out."""
    ls = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", "ls-tree", "-r", "-z", "HEAD", "osv/malicious/"],
                        capture_output=True, check=True).stdout
    blobs = []
    for entry in ls.split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            if path.endswith(b".json"):
                blobs.append((meta.split()[2], path.decode("utf-8", "replace")))
    cat = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, bufsize=1 << 20)

    def feed():
        for sha, _ in blobs:
            cat.stdin.write(sha + b"\n")
        cat.stdin.close()

    threading.Thread(target=feed, daemon=True).start()
    for _, path in blobs:
        head = cat.stdout.readline().split()
        if len(head) != 3:
            raise SourceError(f"can't read {path}")
        body = cat.stdout.read(int(head[2]))
        cat.stdout.read(1)
        try:
            yield path, json.loads(body)
        except ValueError:
            raise SourceError(f"{path} is not valid JSON") from None
    cat.wait()


def spec_of(affected: dict) -> str:
    """OSV versions and ranges as one short string: '*', '1.2.3 1.2.4', '>=9.9.9<10.0.0'."""
    tokens = []
    for r in affected.get("ranges") or []:
        if r.get("type") == "GIT":
            continue
        low = None
        for ev in r.get("events") or []:
            if "introduced" in ev:
                if low is not None:
                    tokens.append(low or "*")
                low = "" if ev["introduced"] == "0" else ">=" + ev["introduced"]
            elif "fixed" in ev:
                tokens.append((low or "") + "<" + ev["fixed"])
                low = None
            elif "last_affected" in ev:
                tokens.append((low or "") + "<=" + ev["last_affected"])
                low = None
        if low is not None:
            tokens.append(low or "*")
    if "*" in tokens:
        tokens = ["*"]
    versions = sorted({str(v) for v in affected.get("versions") or []})
    out = list(dict.fromkeys(tokens)) + versions[:200]
    return " ".join(t for t in out if t and not re.search(r"\s", t))


def attack_of(eco: str, name: str, date: str, text: str, attacks: list) -> str:
    for a in attacks:
        want = a.get("records")
        if not want or not (want["from"] <= date <= want["to"]):
            continue
        if want.get("ecosystems") and eco not in want["ecosystems"]:
            continue
        if want.get("names") and re.search(want["names"], name):
            return a["id"]
        if want.get("text") and re.search(want["text"], text):
            return a["id"]
    return ""


def host_path(path: str) -> str:
    """Keep only a fixed place on the computer, written with ~, $TMP or a %WINDOWS% folder."""
    p = path.strip().replace("$HOME", "~").replace("${HOME}", "~").replace("%USERPROFILE%", "~")
    p = re.sub(r"^(?:\$TMPDIR|\$TMP|/tmp|/private/tmp|%TEMP%|%TMP%)(?=[\\/])", "$TMP", p, flags=re.I)
    p = p.rstrip("/\\")
    if not re.match(r"^(?:~|\$TMP|/var/tmp|/usr/|/etc/|/opt/|/Library/|%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA)%)[\\/]?.", p):
        return ""
    if re.search(r"[<>*?\[\]\s]{1}", p.replace("Start Menu", "")) or p.count("/") + p.count("\\") < 1:
        return ""
    return p.replace("\\", "/")


def read_packages(repo: str, attacks: list):
    lists = {e: [] for e in ECO.values()}
    extensions, leftovers, spam, skipped = {}, {}, 0, []
    for path, rec in records(repo):
        if rec.get("withdrawn"):
            continue
        text = (rec.get("summary") or "") + "\n" + (rec.get("details") or "")
        date = (rec.get("published") or "")[:10]
        rec_id = str(rec.get("id") or "")
        if not re.match(r"^MAL-\d{4}-\d+$", rec_id):
            raise SourceError(f"{path}: unexpected id {rec_id!r}")
        for affected in rec.get("affected") or []:
            pkg = affected.get("package") or {}
            raw_eco, name = pkg.get("ecosystem") or "", pkg.get("name") or ""
            spec = spec_of(affected)
            if not name or not spec or re.search(r"[\t\r\n]", name):
                continue
            if raw_eco.startswith("VSCode"):
                shop = "open-vsx" if "open-vsx" in raw_eco else "vscode"
                if (shop, name.lower()) in SKIP:
                    skipped.append(name)
                else:
                    extensions[(name.lower(), shop)] = (spec, "malware", rec_id, date)
                continue
            eco = ECO.get(raw_eco)
            if not eco:
                continue
            name = clean_name(eco, name)
            if (eco, name) in SKIP:
                skipped.append(name)
                continue
            if SPAM.search(text):
                spam += 1
                continue
            refs = " ".join(r.get("url", "") for r in rec.get("references") or [])
            lists[eco].append((name, spec, rec_id, date, attack_of(eco, name, date, text + refs, attacks)))
            for f in ((rec.get("database_specific") or {}).get("iocs") or {}).get("files") or []:
                if f.get("source") == "PACKAGE_ARCHIVE":
                    continue
                sha = ((f.get("digests") or {}).get("sha256") or "").lower()
                sha = sha if re.match(r"^[0-9a-f]{64}$", sha) else ""
                for p in f.get("paths") or []:
                    hp = host_path(p)
                    if not hp or (not sha and COMMON_FILES.match(hp.rsplit("/", 1)[-1])):
                        continue
                    key = (hp, sha)
                    if key not in leftovers:
                        leftovers[key] = (ECO[raw_eco], name, rec_id, date)
    for rows in lists.values():
        rows.sort()
    return lists, extensions, leftovers, spam, skipped


def hold_back(lists: dict, known_good: dict):
    """A popular package is never bad as a whole. If a record says so, leave it for a person to check."""
    held = []
    for eco, names in known_good.items():
        keep = []
        for row in lists[eco]:
            broad = any(t == "*" or (t[:2] == ">=" and "<" not in t) for t in row[1].split(" "))
            if row[0] in names and broad:
                held.append(f"{eco}/{row[0]} ({row[2]})")
            else:
                keep.append(row)
        lists[eco] = keep
    if len(held) > MAX_HELD:
        raise SourceError(f"{len(held)} popular packages are marked bad as a whole: {', '.join(held[:5])}")
    return held


# ------------------------------------------------------------------ removed extensions

def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "amihacked-data-updater"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read(20 * 1024 * 1024).decode("utf-8")


def read_removed(markdown: str) -> dict:
    out = {}
    for n, line in enumerate(markdown.splitlines(), 1):
        if not line.lstrip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells[0] == "Extension Identifier" or set(cells[0]) <= set("-: "):
            continue
        m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", cells[1]) if len(cells) == 3 else None
        if not m or not re.match(r"^[A-Za-z0-9][\w.-]*\.[\w.-]+$", cells[0]):
            raise SourceError(f"RemovedPackages.md line {n}: can't read {line.strip()[:80]!r}")
        why = [p.strip().lower() for p in re.split(r"[,/;]| and ", re.sub(r"\s+", " ", cells[2]))]
        why = sorted({p.replace("typosquatting", "typo-squatting") for p in why if p in EXT_REASONS})
        if why:
            date = f"{int(m.group(3)):04d}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"
            key = cells[0].lower()
            old = out.get(key)
            out[key] = (max(date, old[0]) if old else date, sorted(set(why) | set(old[1] if old else [])))
    return out


# ------------------------------------------------------------------ attack files

NEEDED = {"id", "title", "date", "what", "effect", "sources"}
KNOWN = NEEDED | {"packages", "records", "extensions", "skills", "leftovers", "before_offline", "first",
                  "effect_on"}
EFFECTS = {"steals", "website", "reports"}


def read_attacks(folder: str = ATTACKS) -> list:
    out = []
    for fn in sorted(os.listdir(folder)):
        if not fn.endswith(".json"):
            continue
        with open(os.path.join(folder, fn), encoding="utf-8") as fh:
            try:
                a = json.load(fh)
            except ValueError as e:
                raise SourceError(f"attacks/{fn}: {e}") from None
        problem = check_attack(a, fn)
        if problem:
            raise SourceError(f"attacks/{fn}: {problem}")
        out.append(a)
    if len({a["id"] for a in out}) != len(out):
        raise SourceError("two attack files share an id")
    return sorted(out, key=lambda a: a["date"], reverse=True)


def check_attack(a: dict, filename: str = "") -> str:
    """Return what's wrong with an attack file, or ''. The tests and the daily job both use this."""
    missing, unknown = NEEDED - set(a), set(a) - KNOWN
    if missing or unknown:
        return f"missing {sorted(missing)}, unknown {sorted(unknown)}"
    if filename and filename != a["id"] + ".json":
        return f"the file should be called {a['id']}.json"
    if not re.match(r"^\d{4}-\d{2}(?:-\d{2})?$", a["date"]):
        return "date should look like 2026-12-22, or 2026-12 when the day isn't known"
    if a["effect"] not in EFFECTS:
        return f"effect should be one of {sorted(EFFECTS)}"
    for system, effect in a.get("effect_on", {}).items():
        if system not in ("mac", "linux", "windows") or effect not in EFFECTS | {"nothing"}:
            return f"effect_on: use mac, linux or windows, with one of {sorted(EFFECTS | {'nothing'})}"
    if not a["sources"] or not all(s.startswith("https://") for s in a["sources"]):
        return "needs at least one https:// source"
    for eco, names in a.get("packages", {}).items():
        if eco not in ECO.values():
            return f"unknown ecosystem {eco!r}"
        for name, versions in names.items():
            if not versions or not all(isinstance(v, str) and v for v in versions):
                return f"{name}: list the exact bad versions"
            if "*" in versions and len(versions) > 1:
                return f"{name}: use '*' alone"
    for left in a.get("leftovers", []):
        kinds = [k for k in ("path", "python", "project") if k in left]
        if len(kinds) != 1 or "what" not in left:
            return f"a leftover needs one of path/python/project, and 'what': {left}"
        if set(left) - {"path", "python", "project", "what", "contains", "sha256", "sure", "os"}:
            return f"unknown key in leftover {left}"
        if "contains" in left:
            try:
                re.compile(left["contains"])
            except re.error as e:
                return f"bad pattern in {left}: {e}"
        if "path" in left and not re.match(r"^(?:~|\$TMP|/|%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA)%/)", left["path"]):
            return f"path must start with ~, $TMP, / or a %FOLDER%: {left['path']}"
        if "\\" in left.get("path", "") + left.get("project", ""):
            return "write paths with /, also for Windows"
    return ""


# ------------------------------------------------------------------ writing

def table(rows) -> str:
    return "".join("\t".join(r).rstrip("\t") + "\n" for r in rows)


def build(lists, extensions, removed, leftovers, attacks) -> dict:
    files = {f"{eco}.tsv": table(rows) for eco, rows in lists.items()}
    ext_rows = []
    for (ext, shop), (spec, why, rec_id, date) in extensions.items():
        ext_rows.append((ext, shop, spec, why, rec_id, date))
    for ext, (date, why) in removed.items():
        if (ext, "vscode") not in extensions:
            ext_rows.append((ext, "any", "*", ",".join(why), "removed by Microsoft", date))
    files["extensions.tsv"] = table(sorted(ext_rows))
    files["leftovers.tsv"] = table(sorted((p, sha or "-", *who) for (p, sha), who in leftovers.items()))
    files["attacks.json"] = json.dumps(attacks, indent=1, ensure_ascii=False) + "\n"
    return files


def lines(text: str) -> int:
    return text.count("\n")


def read_old(name: str) -> str:
    try:
        with open(os.path.join(DATA, name), encoding="utf-8", newline="") as fh:
            return fh.read()
    except OSError:
        return ""


def describe(files: dict) -> list:
    notes = []
    for name, text in files.items():
        old = read_old(name)
        if old == text:
            continue
        label = name.rsplit(".", 1)[0]
        if name == "attacks.json":
            before = {a["id"] for a in json.loads(old)} if old else set()
            new = [a["title"] for a in json.loads(text) if a["id"] not in before]
            notes.append("attacks: " + (", ".join(new[:5]) if new else "details updated"))
            continue
        a, b = set(old.splitlines()), set(text.splitlines())
        notes.append(f"{label}: {lines(text)} (+{len(b - a)}, -{len(a - b)})")
        if label in MINIMUM and lines(text) < MINIMUM[label]:
            raise SourceError(f"{label}: only {lines(text)} entries, expected at least {MINIMUM[label]}")
        if old and lines(text) < lines(old) * (1 - MAX_SHRINK) and lines(old) > 200:
            raise SourceError(f"{label}: shrank from {lines(old)} to {lines(text)} entries")
    return notes


README = os.path.join(ROOT, "README.md")
MARKS = ("<!-- attacks: written by tools/update_data.py -->", "<!-- /attacks -->")


def attack_table(attacks: list) -> str:
    rows = [f"| {a['date']} | [{a['title']}]({a['sources'][0]}) |" for a in attacks]
    head = "| Date | Attack |\n|---|---|\n"
    text = head + "\n".join(rows[:10]) + "\n"
    if len(rows) > 10:
        text += f"\n<details>\n<summary>{len(rows) - 10} older attacks</summary>\n\n" + head + "\n".join(rows[10:]) + "\n\n</details>\n"
    return text


def update_readme(attacks: list) -> bool:
    try:
        with open(README, encoding="utf-8", newline="") as fh:
            old = fh.read()
    except OSError:
        return False
    before, a, rest = old.partition(MARKS[0])
    _, b, after = rest.partition(MARKS[1])
    if not a or not b:
        return False
    new = f"{before}{a}\n\n{attack_table(attacks)}\n{b}{after}"
    if new != old:
        with open(README, "w", encoding="utf-8", newline="") as fh:
            fh.write(new)
    return new != old


def known_good() -> dict:
    out = {}
    for eco in ("npm", "pypi"):
        with open(os.path.join(HERE, f"popular_{eco}.txt"), encoding="utf-8") as fh:
            out[eco] = {clean_name(eco, ln) for ln in fh if ln.strip() and not ln.startswith("#")}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="say what would change, write nothing")
    ap.add_argument("--source", metavar="DIR", help="an existing clone of ossf/malicious-packages")
    ap.add_argument("--removed", metavar="FILE", help="a saved copy of Microsoft's RemovedPackages.md")
    args = ap.parse_args(argv)
    try:
        attacks = read_attacks()
        with tempfile.TemporaryDirectory() as tmp:
            repo = args.source
            if not repo:
                repo = os.path.join(tmp, "mp.git")
                subprocess.run(["git", "clone", "-q", "--depth", "1", "--bare", PACKAGES_REPO, repo], check=True)
            commit = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%H"], capture_output=True, text=True,
                                    check=True).stdout.strip()
            lists, extensions, leftovers, spam, skipped = read_packages(repo, attacks)
        held = hold_back(lists, known_good())
        if args.removed:
            with open(args.removed, encoding="utf-8") as fh:
                markdown = fh.read()
        else:
            markdown = fetch(EXTENSIONS_URL)
        files = build(lists, extensions, read_removed(markdown), leftovers, attacks)
        notes = describe(files)
    except (SourceError, OSError, UnicodeDecodeError, subprocess.CalledProcessError) as e:
        print(f"update_data: stopped, nothing changed: {e}", file=sys.stderr)
        return 2
    if held:
        notes.append(f"held back for a person to check: {', '.join(held)}")
    print(f"update_data: left out {spam} spam packages and {len(skipped)} known false alarms")
    if not args.check and update_readme(attacks) and not notes:
        notes.append("README: list of attacks")
    if not notes:
        print("update_data: already up to date")
        return 0
    for n in notes:
        print("update_data: " + n)
    if args.check:
        return 0
    os.makedirs(DATA, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(DATA, name), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    manifest = {
        "built": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packages_commit": commit,
        "left_out_spam": spam,
        "counts": {n.rsplit(".", 1)[0]: (len(attacks) if n == "attacks.json" else lines(t)) for n, t in files.items()},
        "sha256": {n: hashlib.sha256(t.encode("utf-8")).hexdigest() for n, t in files.items()},
    }
    with open(os.path.join(DATA, "manifest.json"), "w", encoding="utf-8", newline="") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
        fh.write("\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("## amihacked data update\n\n" + "".join(f"- {n}\n" for n in notes))
    with open(os.path.join(ROOT, ".data-changes.txt"), "w", encoding="utf-8") as fh:
        fh.write("; ".join(notes)[:900] + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

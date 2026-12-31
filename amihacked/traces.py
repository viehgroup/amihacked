"""What attacks leave behind: their files, bad editor extensions and fake AI skills."""

import hashlib
import os
import re
from typing import Dict, List, NamedTuple, Optional

from .inventory import DOWNLOADED, INSTALLED, Evidence
from .lists import Hit, Lists
from .names import matches
from .now import Machine, small_json
from .places import Computer


class Trace(NamedTuple):
    path: str
    what: str
    sure: bool
    attacks: tuple = ()     # ids of attack files that leave this behind
    record: str = ""        # or the MAL record that names it
    when: Optional[float] = None


MAX_READ = 20 * 1024 * 1024
MAX_HASH = 300 * 1024 * 1024


def leftovers(pc: Computer, m: Machine, lists: Lists, everywhere: bool = True) -> List[Trace]:
    found: Dict[str, Trace] = {}

    def add(path: str, what: str, sure: bool, attack: str = "", record: str = ""):
        real = os.path.realpath(path)
        old = found.get(real)
        ids = tuple(dict.fromkeys((old.attacks if old else ()) + ((attack,) if attack else ())))
        if old:
            found[real] = old._replace(attacks=ids, sure=old.sure or sure,
                                       what=what if attack and not old.attacks else old.what)
        else:
            found[real] = Trace(path, what, sure, ids, record, _changed(path))

    projects = sorted(m.projects | ({pc.home} if everywhere else set()))
    for a in lists.attacks:
        for left in a.get("leftovers", []):
            if "path" in left:
                places = pc.expand(left["path"]) if everywhere else []
            elif "python" in left:
                places = [os.path.join(d, left["python"]) for d in m.site_packages]
            else:
                places = [os.path.join(p, *left["project"].split("/")) for p in projects]
            for p in places:
                verdict = _judge(p, left)
                if verdict is not None:
                    add(p, left["what"], verdict, attack=a["id"])
    if everywhere:
        for row in lists.rows("leftovers.tsv"):
            if len(row) < 5:
                continue
            pattern, sha, _eco, name, record = row[:5]
            for p in pc.expand(pattern):
                same = sha != "-" and _sha256(p) == sha
                if same or sha == "-":
                    add(p, f"left behind by the bad package {name}", same, record=record)
    return sorted(found.values(), key=lambda t: (not t.sure, t.path))


def _judge(path: str, left: dict) -> Optional[bool]:
    """True: only the attack makes this. False: worth a look. None: not there, or not a match."""
    if not os.path.lexists(path):
        return None
    if "contains" in left:
        text = _read(path)
        if text is None or not re.search(left["contains"], text):
            return None
    if "sha256" in left and _sha256(path) in left["sha256"]:
        return True
    return bool(left.get("sure"))


def _read(path: str) -> Optional[str]:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_READ:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _sha256(path: str) -> str:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_HASH:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return ""


def _changed(path: str) -> Optional[float]:
    try:
        return os.lstat(path).st_mtime
    except OSError:
        return None


# ------------------------------------------------------------------ editor extensions

def bad_extensions(m: Machine, lists: Lists) -> List[Hit]:
    if not m.extensions:
        return []
    ids = {e.id for e in m.extensions}
    rules = []
    for a in lists.attacks:
        for x in a.get("extensions", []):
            rules.append((x["id"].lower(), x["shop"], " ".join(x["versions"]), "malware", "", a["date"], a["id"]))
    for row in lists.rows("extensions.tsv"):
        if row[0] in ids and len(row) >= 6:
            rules.append((*row[:6], ""))
    hits: Dict[tuple, Hit] = {}
    for ext_id, shop, spec, why, record, date, attack in rules:
        for e in m.extensions:
            if e.id != ext_id or not _same_shop(shop, e.shop) or not matches("vscode", e.version, spec):
                continue
            key = (e.id, e.version)
            old = hits.get(key)
            ev = Evidence(DOWNLOADED if e.past else INSTALLED, e.path, e.when, None, e.editor)
            note = "" if attack or "malware" in why else f"Microsoft removed it from its store: {why.replace(',', ', ')}."
            if record == "removed by Microsoft" and "malware" in why:
                note = "Microsoft removed it from its store as malware."
            hits[key] = Hit("extension", e.id, e.version, "malware" in why or bool(old and old.sure),
                            attack or (old.attack if old else ""),
                            record if record.startswith("MAL-") else (old.record if old else ""), date, "",
                            tuple(dict.fromkeys((old.evidence if old else ()) + (ev,))), (old.note if old else "") or note)
    return sorted(hits.values(), key=lambda h: (not h.sure, h.name))


def _same_shop(rule: str, shop: str) -> bool:
    # Cursor's store carries what Open VSX carries, plus a few of its own.
    return rule in ("any", shop) or (rule == "open-vsx" and shop == "cursor")


# ------------------------------------------------------------------ AI skills

_FREE_HOST = re.compile(r"\b([a-z0-9][a-z0-9-]*\.surge\.sh)\b", re.I)


def bad_skills(m: Machine, lists: Lists) -> List[Hit]:
    hits: Dict[str, Hit] = {}

    def add(name, path, sure, attack, note):
        old = hits.get(name)
        ev = Evidence(INSTALLED, path, _changed(path))
        if old:
            ev_all = tuple(dict.fromkeys(old.evidence + (ev,)))
            hits[name] = old._replace(sure=old.sure or sure, evidence=ev_all,
                                      note=note if sure and not old.sure else old.note)
        else:
            hits[name] = Hit("skill", name, "", sure, attack, "", lists.by_id[attack]["date"], "", (ev,), note)

    for a in lists.attacks:
        want = a.get("skills")
        if not want:
            continue
        for skill in m.skills:
            for rel in want.get("files", []):
                if os.path.lexists(os.path.join(skill, *rel.split("/"))):
                    add(os.path.basename(skill), skill, True, a["id"], f"It holds {rel}, the attack's hidden program.")
                    break
        hosts, repos = {h.lower() for h in want.get("hosts", [])}, {r.lower() for r in want.get("repos", [])}
        for lock in m.skill_locks:
            for name, text in _lock_entries(lock):
                from_hosts = {h.lower() for h in _FREE_HOST.findall(text)}
                bad = sorted(from_hosts & hosts) + sorted(r for r in repos if r in text.lower())
                if bad:
                    add(name, lock, True, a["id"], f"It came from {bad[0]}, one of the attack's addresses.")
                elif from_hosts:
                    add(name, lock, False, a["id"],
                        f"It came from {sorted(from_hosts)[0]}. The fake skills used the same free host, surge.sh.")
    return sorted(hits.values(), key=lambda h: (not h.sure, h.name))


def _lock_entries(path: str):
    """The skills command keeps a list of what it installed, and from where."""
    import json
    data = small_json(path, 20 * 1024 * 1024)
    skills = data.get("skills")
    if isinstance(skills, dict):
        for name, entry in skills.items():
            yield str(name), json.dumps(entry)
    elif isinstance(skills, list):
        for entry in skills:
            name = entry.get("name") if isinstance(entry, dict) else None
            yield str(name or "a skill"), json.dumps(entry)
    else:
        yield "a skill", _read(path) or ""

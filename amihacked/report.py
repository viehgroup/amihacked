"""Turn the findings into an answer a tired person can act on."""

import json
import os
import re
import shutil
import sys
import textwrap
from typing import Dict, List, NamedTuple, Optional

from . import __version__
from .inventory import DOWNLOADED, INSTALLED, KEPT, LISTED, RAN, STRONG, WAS_LISTED, Evidence, day, day_and_time
from .lists import Hit, Lists
from .logins import Login
from .names import ECOSYSTEMS
from .places import Computer, clean_text
from .traces import Trace

YES, MAYBE, NO = "yes", "maybe", "no"


class Case(NamedTuple):
    """One attack, with everything on this computer that points to it."""
    attack: Optional[dict]
    title: str
    hits: List[Hit]
    traces: List[Trace]
    sure: bool
    effect: str = "steals"  # what it did on this kind of computer: steals, website, reports or nothing


class Result(NamedTuple):
    answer: str
    cases: List[Case]
    steps: List[str]
    logins: List[Login]
    checked: Dict[str, int]
    problems: List[str]     # something was not checked, so a clean answer is not the whole answer
    notes: List[str]        # good to know, but nothing is missing
    scope: str              # "this computer" or "this folder"


# ------------------------------------------------------------------ sorting findings into attacks

def build(pc: Computer, lists: Lists, hits: List[Hit], traces: List[Trace], logins: List[Login], checked: Dict[str, int],
          problems: List[str], notes: List[str], scope: str) -> Result:
    groups: Dict[str, dict] = {}

    def group(key: str) -> dict:
        return groups.setdefault(key, {"hits": [], "traces": []})

    for h in hits:
        group(h.attack or f"{h.eco}/{h.name}")["hits"].append(h)
    named = {h.attack for h in hits if h.attack}
    records = {h.record: h.attack or f"{h.eco}/{h.name}" for h in hits if h.record}
    for t in traces:
        home = next((a for a in t.attacks if a in named), "") or (t.attacks[0] if t.attacks else "") \
            or records.get(t.record, "") or f"trace/{t.record}"
        group(home)["traces"].append(t)
    cases = []
    for key, g in groups.items():
        a = lists.by_id.get(key)
        if a:
            title = a["title"]
        elif g["hits"]:
            h = g["hits"][0]
            title = f"{h.name} {h.version}".strip()
        else:
            title = "Files left behind by a known bad package"
        traced = any(t.sure for t in g["traces"])
        effect = (a or {}).get("effect", "steals")
        if not traced:  # a file it left behind proves that it did run here
            effect = (a or {}).get("effect_on", {}).get(pc.system, effect)
        sure = (traced or any(h.sure for h in g["hits"])) and effect != "nothing"
        cases.append(Case(a, title, g["hits"], g["traces"], sure, effect))
    cases.sort(key=lambda c: (c.sure, _newest(c)), reverse=True)
    answer = YES if any(c.sure for c in cases) else MAYBE if cases else NO
    return Result(answer, cases, _steps(pc, answer, cases, logins), logins, checked, problems, notes, scope)


def _newest(c: Case) -> str:
    return (c.attack or {}).get("date") or max((h.date for h in c.hits), default="") or ""


CLEAN_CACHE = {"npm cache": "npm cache clean --force", "npm log": "npm cache clean --force",
               "yarn cache": "yarn cache clean", "pnpm store": "pnpm store prune", "bun cache": "bun pm cache rm",
               "pip cache": "pip cache purge", "uv cache": "uv cache clean", "gem cache": "gem cleanup",
               "NuGet cache": "dotnet nuget locals all --clear", "Go cache": "go clean -modcache"}


def _steps(pc: Computer, answer: str, cases: List[Case], logins: List[Login]) -> List[str]:
    if answer == NO:
        return []
    out: List[str] = []
    sure = [c for c in cases if c.sure]
    only_asked = any(not c.sure and any(h.evidence and not h.clash and not any(e.kind in STRONG for e in h.evidence)
                                        for h in c.hits) for c in cases)
    ask = ("Find out who installed {} during those days, and run amihacked on those computers and build servers too.")
    if answer == MAYBE:
        if only_asked:
            out.append(ask.format("these projects"))
        harmless = [c for c in cases if c.effect == "nothing"]
        if harmless:
            out.append("Move your projects to a clean version of the packages above.")
            if len(harmless) == len(cases):
                return out
        if any(h.clash for c in cases for h in c.hits):
            out.append("Check whether the package is your own or your company's. If it is, only the name is the same and "
                       "you can ignore it.")
        if any(c.traces for c in cases) or any(h.eco in ("extension", "skill") for c in cases for h in c.hits):
            out.append("Look at the files and names above. If you don't know where one came from, treat it as real.")
        out.append("Not sure? Act as if the answer was yes: remove the bad version, then change your logins from another "
                   "computer.")
        return out
    stealing = [c for c in sure if c.effect == "steals"]

    def add(field: str) -> None:
        for c in stealing:
            for line in (c.attack or {}).get(field, []):
                if line not in out:
                    out.append(line)

    add("before_offline")
    if stealing:
        out.append("Take this computer off the internet. If it belongs to your work, tell your security team before you "
                   "delete anything.")
    add("first")
    if any(t.sure for c in sure for t in c.traces):
        out.append("Delete the files listed under \"Left behind\".")
    if any(h.eco == "extension" for c in sure for h in c.hits):
        out.append("Uninstall the bad editor extension, and install a clean version only from its maker's page.")
    if any(h.eco == "skill" for c in sure for h in c.hits):
        out.append("Delete the bad AI skill from every agent on this computer, not just one.")
    packages = [h for c in sure for h in c.hits if h.eco in ECOSYSTEMS]
    if packages:
        hows = {e.how for h in packages for e in h.evidence if e.kind in STRONG}
        cmds = sorted({CLEAN_CACHE[x] for x in hows if x in CLEAN_CACHE})
        out.append("Remove the bad version from your projects" + (
            ", then empty the download cache so it can't come back: " + ", ".join(cmds) if cmds else "") + ".")
    if any(c.effect == "website" for c in sure):
        out.append("Build every website that used these packages again with clean versions, and publish it.")
    if stealing:
        if logins:
            out.append("From another computer or your phone, change every login in the list below. All of them could be "
                       "read on this computer.")
        else:
            out.append("From another computer or your phone, change every login you used on this computer.")
        out.append("Look for things you didn't do: new repos, keys and tokens on GitHub, new releases of your packages, "
                   "new users in your cloud.")
        out.append("If this computer handles money, customer data or production systems, reinstall it. Nobody can prove "
                   "that every trace is gone.")
    if only_asked:
        out.append(ask.format("the projects marked MAYBE"))
    return out


# ------------------------------------------------------------------ words for evidence

def tell_evidence(pc: Computer, e: Evidence, eco: str) -> str:
    where = pc.show(e.where)
    if eco == "skill":
        return f"in {where}"
    if eco == "extension":
        return (f"was in {e.how}" if e.kind == DOWNLOADED else f"installed in {e.how}") + (
            f" on {day(e.when)}" if e.when else "") + f"\n{where}"
    if e.kind == RAN:
        return f"its install script ran here on {day_and_time(e.when)}\n{where}" if e.when else \
            f"its install script ran here\n{where}"
    if e.kind == INSTALLED:
        return f"installed right now\n{where}"
    if e.kind == KEPT:
        return f"an old copy is still here, from {day(e.when)}\n{where}"
    if e.kind == DOWNLOADED:
        return f"downloaded to this computer on {day_and_time(e.when)} ({e.how})\n{where}" if e.when else \
            f"downloaded to this computer ({e.how})\n{where}"
    if e.kind == LISTED:
        return f"a project asks for it right now\n{where}"
    if e.when and e.until and e.until >= e.when:
        span = f"on {day(e.when)}" if day(e.when) == day(e.until) else f"from {day(e.when)} to {day(e.until)}"
    elif e.when:
        span = f"since {day(e.when)}"
    elif e.until:
        span = f"until {day(e.until)}"
    else:
        span = "in the past"
    return f"a project asked for it {span} (git history)\n{where}"


def best_evidence(items) -> List[Evidence]:
    """One line for how it got onto this computer, and one for the project that asked for it."""
    here = [e for e in items if e.kind in STRONG]
    now = [e for e in items if e.kind == LISTED]
    past = [e for e in items if e.kind == WAS_LISTED and e.where not in {x.where for x in now}]
    if here and here[0].kind == INSTALLED:
        now = []  # the lockfile next to it adds nothing
    return here[:1] + (now or past)[:1 if here else 3]


# ------------------------------------------------------------------ the screen

ON_THIS_ONE = {
    "nothing": "On this kind of computer it did nothing. Move to a clean version and you're done.",
    "reports": "On this kind of computer it only sent basic details, such as its name and address. It took no logins.",
}


class Paint:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, text: str, *codes: int) -> str:
        return f"\033[{';'.join(map(str, codes))}m{text}\033[0m" if self.on and text else text


def wants_color(stream) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not getattr(stream, "isatty", lambda: False)() or os.environ.get("TERM") == "dumb":
        return False
    return sys.platform != "win32" or _windows_colors()


def _windows_colors() -> bool:
    """Older Windows consoles show colors only after a program switches them on."""
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        handle, mode = kernel.GetStdHandle(-11), ctypes.c_ulong()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))
    except (AttributeError, OSError):
        return False


def screen(pc: Computer, r: Result, lists: Lists, color: bool = False, width: int = 0) -> str:
    p = Paint(color)
    width = max(60, min(width or shutil.get_terminal_size((92, 24)).columns, 96))
    out: List[str] = []

    def para(text: str, indent: int = 2, first: Optional[int] = None, *codes: int):
        lead = " " * (indent if first is None else first)
        lines = textwrap.wrap(text, width - indent, break_long_words=False, break_on_hyphens=False)
        for i, line in enumerate(lines or [""]):
            out.append((lead if i == 0 else " " * indent) + p(line, *codes))

    out.append("")
    out.append("  " + p("amihacked", 1) + p(f" {__version__}   lists from {_date(lists.built)}", 2))
    out.append("")
    para(_checked_line(r, lists), 2, None, 2)
    out.append("")
    if r.answer == YES:
        n = sum(1 for c in r.cases if c.sure)
        out.append("  " + p(" YES ", 1, 97, 41) + p(
            f"  {r.scope.capitalize()} was hit by {'a known attack' if n == 1 else f'{n} known attacks'}.", 1, 31))
    elif r.answer == MAYBE:
        out.append("  " + p(" MAYBE ", 1, 30, 43) + p("  Something needs a closer look.", 1, 33))
    else:
        where = ("in " if "folder" in r.scope else "on ") + r.scope
        out.append("  " + p(" NO SIGNS ", 1, 30, 42) + p(f"  No known attack was found {where}.", 1, 32))
    out.append("")
    for i, c in enumerate(r.cases, 1):
        date = _date((c.attack or {}).get("date") or max((h.date for h in c.hits), default=""))
        label = f"  {i}  " + p(clean_text(c.title), 1)
        if r.answer == YES:
            label += "   " + (p("HIT", 1, 31) if c.sure else p("MAYBE", 1, 33))
        out.append(label + (p(f"   {'attack of' if c.attack else 'reported'} {date}", 2) if date else ""))
        if c.attack:
            para(c.attack["what"], 5)
            if c.effect in ON_THIS_ONE:
                para(ON_THIS_ONE[c.effect], 5, None, 1)
        elif c.hits and c.hits[0].note:
            para(clean_text(c.hits[0].note), 5)
        elif c.hits:
            kind = {"extension": "editor extension", "skill": "AI skill"}.get(
                c.hits[0].eco, f"{ECOSYSTEMS.get(c.hits[0].eco)} package")
            para(f"Security teams reported this {kind} as malicious.", 5)
        out.append("")
        shown = c.hits[:8]
        for h in shown:
            name = clean_text(f"{h.name} {h.version}".strip())
            kind = {"extension": "extension", "skill": "AI skill"}.get(h.eco, ECOSYSTEMS.get(h.eco, h.eco))
            out.append("     " + p("●", 31 if h.sure else 33) + " " + p(name, 1) + p(f"  {kind}", 2))
            if h.clash:
                para(f"A bad package has the same name, but {clean_text(h.clash)}. It may be your own.", 7)
            if h.note and c.attack:
                para(clean_text(h.note), 7)
            shown_here = best_evidence(h.evidence)
            for e in shown_here:
                head, _, where = tell_evidence(pc, e, h.eco).partition("\n")
                para(head, 7)
                if where:
                    out.append("         " + p(where, 2))
            more = len({e.where for e in h.evidence if e.kind in (LISTED, WAS_LISTED)} - {e.where for e in shown_here})
            if more and h.eco in ECOSYSTEMS:
                para(f"and in {'at least ' if more > 3 else ''}{more} more place{'s' if more > 1 else ''}", 7, None, 2)
        if len(c.hits) > len(shown):
            out.append(f"       and {len(c.hits) - len(shown)} more packages from this attack")
        if c.traces:
            out.append("     " + p("Left behind", 1))
            for t in c.traces:
                out.append("     " + p("●", 31 if t.sure else 33) + " " + pc.show(t.path) + (
                    p(f"  {day(t.when)}", 2) if t.when else ""))
                para(clean_text(t.what) + ("" if t.sure else ". Something harmless could have this name too"), 7, None, 2)
        links = (c.attack or {}).get("sources", [])[:2] or [
            f"https://osv.dev/vulnerability/{x}" for x in dict.fromkeys(
                [h.record for h in c.hits if h.record] + [t.record for t in c.traces if t.record])][:2]
        for i2, link in enumerate(links):
            out.append("     " + p(("Read more: " if i2 == 0 else "           ") + link, 2))
        out.append("")
    if r.steps:
        out.append("  " + p("What to do now" + (", in this order" if r.answer == YES else ""), 1))
        for i, s in enumerate(r.steps, 1):
            for j, part in enumerate(s.split("   ")):
                para((f"{i}. " if j == 0 else "") + part, 7, 4 if j == 0 else 7)
        out.append("")
    if r.answer == YES and r.logins and any(c.effect == "steals" for c in r.cases if c.sure):
        out += _login_lines(p, "Logins on this computer. Change all of them", r.logins)
        out.append("")
    if r.problems:
        out.append("  " + p("Not checked", 1, 33))
        for x in r.problems:
            para("- " + clean_text(x), 4, 2)
        out.append("")
    if r.answer == NO:
        para("This looks for attacks that are already known. Run it again after the next big one.", 2, None, 2)
        if r.logins and r.scope == "this computer":
            kinds = f"{len(r.logins)} kinds of login are" if len(r.logins) > 1 else "One kind of login is"
            para(f"{kinds} stored here. To see what a thief would get, add this to the command: logins", 2, None, 2)
    for n in r.notes:
        para(clean_text(n), 2, None, 2)
    while out and not out[-1]:
        out.pop()
    return "\n".join(out) + "\n"


def _login_lines(p: Paint, title: str, logins: List[Login]) -> List[str]:
    out = ["  " + p(title, 1)]
    wide = max(len(x.name) for x in logins) + 2
    for x in logins:
        out.append("    " + p("□ ", 2) + x.name.ljust(wide) + p(x.fix, 2))
    return out


def logins_screen(pc: Computer, logins: List[Login], color: bool = False) -> str:
    p = Paint(color)
    if not logins:
        return "\n  No stored logins found in the usual places.\n"
    n = len(logins)
    out = ["", f"  A thief on this computer could read {p(f'{n} kinds of login' if n > 1 else 'one kind of login', 1)}."]
    out.append("  " + p("amihacked only looks at whether each one is there. It never reads or shows what's inside.", 2))
    out.append("")
    wide = max(len(x.name) for x in logins) + 2
    for x in logins:
        out.append("  " + p("● ", 33) + x.name.ljust(wide) + p(pc.show(x.path), 2))
    out += ["", "  " + p("To replace one, start here", 1)]
    for x in logins:
        out.append("    " + x.name.ljust(wide) + p(x.fix, 2))
    return "\n".join(out) + "\n"


def _date(iso: str) -> str:
    import time
    m = re.match(r"^(\d{4})-(\d\d)(?:-(\d\d))?", iso or "")
    if not m:
        return ""
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3) or 1)
    try:
        t = time.strptime(f"{y}-{mo}-{d}", "%Y-%m-%d")
    except ValueError:
        return iso[:10]
    return time.strftime("%b %d, %Y" if m.group(3) else "%B %Y", t).replace(" 0", " ")


def _n(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _checked_line(r: Result, lists: Lists) -> str:
    c = r.checked
    parts = [_n(c.get("projects", 0), "project")]
    if c.get("packages"):
        parts.append(_n(c["packages"], "package") + " in use")
    if c.get("seen_before"):
        parts.append(_n(c["seen_before"], "package") + " from the past")
    if c.get("extensions"):
        parts.append(_n(c["extensions"], "editor extension"))
    if c.get("skills"):
        parts.append(_n(c["skills"], "AI skill"))
    known = f"{lists.packages:,} bad packages, {lists.counts.get('extensions', 0):,} bad extensions and " \
            f"{len(lists.attacks)} big attacks"
    return "Checked " + ", ".join(parts) + f" against {known}."


# ------------------------------------------------------------------ for programs and AI agents

def as_json(pc: Computer, r: Result, lists: Lists) -> str:
    def evidence(e: Evidence) -> dict:
        d = {"kind": e.kind, "where": clean_text(e.where, 1000)}
        if e.how:
            d["how"] = e.how
        if e.when:
            d["when"] = _iso(e.when)
        if e.until:
            d["until"] = _iso(e.until)
        return d

    cases = []
    for c in r.cases:
        cases.append({
            "attack": (c.attack or {}).get("id"), "title": clean_text(c.title), "sure": c.sure,
            "date": (c.attack or {}).get("date") or max((h.date for h in c.hits), default="") or None,
            "what_it_did": (c.attack or {}).get("what"),
            "effect": c.effect,
            "found": [{"type": "package" if h.eco in ECOSYSTEMS else h.eco, "ecosystem": ECOSYSTEMS.get(h.eco),
                       "name": clean_text(h.name), "version": clean_text(h.version) or None, "sure": h.sure,
                       "record": h.record or None, "maybe_your_own": clean_text(h.clash) or None,
                       "note": clean_text(h.note) or None, "evidence": [evidence(e) for e in h.evidence]} for h in c.hits],
            "left_behind": [{"path": clean_text(t.path, 1000), "what": t.what, "sure": t.sure} for t in c.traces],
            "sources": (c.attack or {}).get("sources") or [
                f"https://osv.dev/vulnerability/{h.record}" for h in c.hits[:3] if h.record]})
    return json.dumps({
        "tool": "amihacked", "version": __version__, "answer": r.answer, "scope": r.scope, "complete": not r.problems,
        "attacks_found": cases, "what_to_do": r.steps,
        "logins_on_this_computer": [{"name": x.name, "path": clean_text(x.path, 1000), "how_to_replace": x.fix}
                                    for x in r.logins],
        "checked": r.checked, "not_checked": [clean_text(x, 1000) for x in r.problems], "notes": r.notes,
        "lists": {"built": lists.built, "bad_packages": lists.packages,
                  "bad_extensions": lists.counts.get("extensions", 0), "big_attacks": len(lists.attacks)},
    }, indent=2)


def _iso(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def exit_code(r: Result) -> int:
    """0 nothing found, 1 something found, 2 nothing found but part of the check did not finish."""
    return 1 if r.answer != NO else 2 if r.problems else 0


def say(text: str, stream=None) -> None:
    stream = stream or sys.stdout
    enc = getattr(stream, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
    except (UnicodeEncodeError, LookupError):  # an old Windows console, or output sent to a file there
        text = text.replace("●", "*").replace("□", "-").replace("…", "...").encode("ascii", "replace").decode("ascii")
    stream.write(text)

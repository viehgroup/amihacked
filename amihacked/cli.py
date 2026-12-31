"""The amihacked command."""

import argparse
import os
import sys
import time

from . import __version__, before, logins, now, report, traces
from .inventory import DOWNLOADED, INSTALLED, KEPT, LISTED, RAN, WAS_LISTED
from .lists import find_packages, lookup, open_lists
from .names import ECOSYSTEMS
from .places import Computer, clean_text

HELP = """\
Was this computer hit by a known package, extension or AI skill attack?

  amihacked                      check this computer
  amihacked FOLDER               check one project
  amihacked lookup axios@1.14.1  is this version bad?
  amihacked logins               which logins could a thief read here?
  amihacked attacks              the big attacks it knows by name

It only reads. Nothing about your computer is sent anywhere: the lists are
downloaded, and everything is compared here.
"""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="amihacked", description=HELP, formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Exit codes: 0 no signs, 1 something was found, 2 the check could not finish.")
    p.add_argument("folders", nargs="*", metavar="FOLDER", help="check only these folders")
    p.add_argument("--also", action="append", default=[], metavar="FOLDER",
                   help="check the whole computer and this folder too, for projects outside your home folder")
    p.add_argument("--json", action="store_true", help="answer in JSON, for scripts and AI agents")
    p.add_argument("--offline", action="store_true", help="don't download newer lists")
    p.add_argument("--no-history", action="store_true", help="skip the git history of your projects")
    p.add_argument("--days", type=int, default=730, metavar="N", help="how far to look back in git history (730)")
    p.add_argument("--lists", metavar="FOLDER", help=argparse.SUPPRESS)
    p.add_argument("--version", action="version", version=f"amihacked {__version__}")
    return p


class Progress:
    def __init__(self, on: bool):
        self.on, self.last = on, ""

    def __call__(self, text: str) -> None:
        if self.on:
            width = 78
            sys.stderr.write("\r  " + text[:width].ljust(min(width, max(len(self.last), len(text)))))
            sys.stderr.flush()
            self.last = text

    def clear(self) -> None:
        if self.on and self.last:
            sys.stderr.write("\r" + " " * (len(self.last) + 4) + "\r")
            sys.stderr.flush()


def check(pc: Computer, args, tell) -> report.Result:
    lists, note = open_lists(pc, args.offline, args.lists)
    m = now.Machine()
    whole = not args.folders
    problems = [note] if note else []
    tell("looking for projects")
    if whole:
        now.walk(pc, m, [pc.home], tell, whole_home=True)
        if args.also:
            now.walk(pc, m, args.also, tell)
        now.installed_everywhere(pc, m)
        now.extensions(pc, m)
        for lock in (".agents/.skill-lock.json", ".claude/.skill-lock.json"):
            path = pc.under_home(*lock.split("/"))
            if os.path.isfile(path) and path not in m.skill_locks:
                m.skill_locks.append(path)
        before.caches(pc, m, tell)
    else:
        now.walk(pc, m, args.folders, tell)
        for folder in args.folders:
            m.projects.add(os.path.abspath(folder if os.path.isdir(folder) else os.path.dirname(folder) or "."))
            _repo_above(m, folder)
    history = 0
    if not args.no_history:
        history = before.git_history(pc, m, args.days, tell=tell)
    tell("comparing with the lists")
    hits = find_packages(m.inv, lists, pc.private_scopes(m.npmrcs), pc.private_python_index()) + traces.bad_extensions(m, lists) + traces.bad_skills(m, lists)
    left = traces.leftovers(pc, m, lists, everywhere=whole)
    here = logins.stored(pc, m.env_files) if whole else []
    checked = {
        "projects": len({p for p in m.projects if p != pc.home}), "lockfiles": len(m.lockfiles),
        "packages": m.inv.total([INSTALLED, LISTED]), "installed": m.inv.total([INSTALLED]),
        "seen_before": m.inv.total([DOWNLOADED, RAN, KEPT, WAS_LISTED]),
        "git_histories": history, "extensions": len({(e.id, e.editor) for e in m.extensions if not e.past}),
        "skills": len(m.skills)}
    notes = []
    if m.unreadable:
        first, more = pc.show(m.unreadable[0]), len(m.unreadable) - 1
        notes.append(f"{more + 1} folders could not be opened, such as {first}." if more
                     else f"One folder could not be opened: {first}.")
    if whole and not args.also:
        notes.append("Projects outside your home folder? Add this to the command: --also FOLDER")
    for d in m.other_disks[:5]:
        if not any(os.path.realpath(d).startswith(os.path.realpath(x)) for x in args.also):
            problems.append(f"{pc.show(d)} is on another disk. To check it too, add this to the command: --also {pc.show(d)}")
    problems += m.unfinished
    return report.build(pc, lists, hits, left, here, checked, problems, notes,
                        "this computer" if whole else "this folder"), lists


def _repo_above(m: now.Machine, folder: str) -> None:
    """A folder inside a repo: use the repo's history, but only for lockfiles in that folder."""
    here = os.path.abspath(folder if os.path.isdir(folder) else os.path.dirname(folder) or ".")
    if any(r == here or r.startswith(here + os.sep) for r in m.repos):
        return
    if any(here.startswith(r + os.sep) for r in m.repos):
        return
    up = os.path.dirname(here)
    while up and up != os.path.dirname(up):
        if os.path.exists(os.path.join(up, ".git")):
            m.repos.append(here)
            return
        up = os.path.dirname(up)


def do_lookup(pc: Computer, words, offline: bool, folder) -> int:
    if not words:
        print("Which package? For example: amihacked lookup axios@1.14.1", file=sys.stderr)
        return 2
    lists, note = open_lists(pc, offline, folder)
    found_any = False
    for word in words:
        eco, _, rest = word.partition(":")
        if eco.lower() in ECOSYSTEMS and rest:
            ecos, word = [eco.lower()], rest
        else:
            ecos = list(ECOSYSTEMS)
        if "==" in word:
            name, _, version = word.partition("==")
        else:
            at = word.find("@", 1)
            name, version = (word[:at], word[at + 1:]) if at > 0 else (word, "")
        rows = [(e, r) for e in ecos for r in lookup(lists, e, name, version)]
        shown = clean_text(word)
        if not rows:
            print(f"{shown}: not on the lists")
            continue
        found_any = True
        done = set()
        for e, (spec, record, date, attack) in sorted(rows, key=lambda x: not x[1][3]):
            if e in done:
                continue
            done.add(e)
            if not record:
                record = next((r[1] for e2, r in rows if e2 == e and r[1]), "")
            versions = "every version" if spec.split(" ")[0] == "*" else spec.replace(" ", ", ")
            title = lists.by_id[attack]["title"] if attack else ""
            print(f"{shown}: BAD ({ECOSYSTEMS[e]}). Bad versions: {versions}. Reported {date}.")
            if attack:
                print(f"  {title}: {lists.by_id[attack]['what']}")
            if record:
                print(f"  https://osv.dev/vulnerability/{record}")
    if note:
        print(note, file=sys.stderr)
    return 1 if found_any else 0


def do_attacks(pc: Computer, offline: bool, folder) -> int:
    lists, _ = open_lists(pc, offline, folder)
    for a in lists.attacks:
        print(f"{a['date']:<11} {a['title']}")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    word = argv[0] if argv and argv[0] in ("lookup", "logins", "attacks") else ""
    args = parser().parse_args(argv[1:] if word else argv)
    pc = Computer()
    if word == "lookup":
        return do_lookup(pc, args.folders, args.offline, args.lists)
    if word == "attacks":
        return do_attacks(pc, args.offline, args.lists)
    if word == "logins":
        found = logins.stored(pc)
        report.say(report.logins_screen(pc, found, report.wants_color(sys.stdout)))
        return 0
    for f in args.folders + args.also:
        if not os.path.exists(f):
            print(f"amihacked: there is no {clean_text(f)}", file=sys.stderr)
            return 2
    tell = Progress(sys.stderr.isatty() and not args.json)
    started = time.monotonic()
    try:
        result, lists = check(pc, args, tell)
    except KeyboardInterrupt:
        tell.clear()
        print("Stopped. Nothing was changed.", file=sys.stderr)
        return 130
    tell.clear()
    result.checked["seconds"] = round(time.monotonic() - started, 1)
    if args.json:
        report.say(report.as_json(pc, result, lists) + "\n")
    else:
        report.say(report.screen(pc, result, lists, report.wants_color(sys.stdout)))
    return report.exit_code(result)

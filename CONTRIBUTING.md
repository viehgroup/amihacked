# Add an attack

A new attack is in the news and amihacked doesn't know it by name? One small file fixes that, and everybody gets it
the same day.

1. Copy a file in [`attacks/`](attacks), for example `pyxcp-2026-12.json`, and name it `what-happened-YEAR-MONTH.json`.
2. Fill it in:

| Field | What goes in it |
|---|---|
| `id` | The file name without `.json` |
| `title` | What people call it, such as `axios 1.14.1 and 0.30.4` |
| `date` | The first day of the attack, `2026-12-22` |
| `effect` | `steals` (took logins or gave control), `website` (only harms pages built with it) or `reports` (only sent basic details) |
| `effect_on` | Only when it differs by system, such as `{"mac": "nothing"}` for a Windows-only program |
| `what` | What it did, in one to three plain sentences |
| `packages` | Exact bad versions, by `npm`, `pypi`, `crates`, `rubygems`, `nuget`, `go` or `packagist`. Use `"*"` only for a package that was never real. |
| `extensions` | `id`, `versions` and `shop`: `vscode`, `open-vsx`, `cursor` or `any` |
| `leftovers` | Files it leaves on a computer, see below |
| `first` | Steps that must come before the usual ones, such as stopping a watcher |
| `before_offline` | Only for attacks that do damage when they lose their connection: what to stop before going offline |
| `sources` | At least one link to the research. Without it we can't check your file. |

3. Run `python -m unittest discover -s tests -p "test_*.py"` and open a pull request.

## Leftovers

Each one has `what` (one short line) and one of these:

- `path`: a fixed place. Start it with `~`, `$TMP`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%` or `/`. Always write `/`,
  also for Windows.
- `python`: a file in Python's `site-packages`
- `project`: a file inside a project, such as `.vscode/setup.mjs`

Then say how sure it is:

- `"sure": true` when nothing harmless makes this file. It turns the answer into YES, so be strict.
- `"sure": false` when something harmless could have the same name. It turns the answer into MAYBE.
- `contains`: a pattern that has to be in the file. Use it for files everybody has, such as `.claude/settings.json`.
- `sha256`: known fingerprints. A match always counts as sure.

# Report a false alarm

Open an issue with the line amihacked showed you. You can shorten your own paths. Never paste tokens or the contents of
login files.

# Change the code

There is nothing to install: it's plain Python 3.9+ with no dependencies. `tests/pretend.py` builds a pretend computer
out of harmless files, so new checks can be tested without going near real malware. Please never add real malware, or
links that download it.

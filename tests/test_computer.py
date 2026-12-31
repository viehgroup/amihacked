"""A pretend computer: what is found, what is left alone, and what is said about it."""

import calendar
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

from pretend import Pretend
from amihacked import before, cli, logins, report
from amihacked.lists import Lists
from amihacked.places import clean_text

FROZEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lists")  # so new data can't break the tests
T = lambda s: calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M"))  # noqa: E731
GIT = shutil.which("git")
POSIX = os.name == "posix"


class Case(unittest.TestCase):
    system = "linux"

    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="amihacked-test-")
        self.addCleanup(shutil.rmtree, self.top, True)
        self.c = Pretend(self.top, self.system)

    def check(self, *args):
        a = cli.parser().parse_args(["--lists", FROZEN, *args])
        self.result, self.lists = cli.check(self.c.pc, a, lambda s: None)
        return self.result

    def names(self, sure=None):
        return {(h.name, h.version) for c in self.result.cases for h in c.hits if sure is None or h.sure == sure}

    def left(self, sure=None):
        return {self.c.pc.show(t.path).replace("\\", "/") for c in self.result.cases for t in c.traces
                if sure is None or t.sure == sure}

    def text(self):
        return report.screen(self.c.pc, self.result, self.lists, width=96)

    def words(self):
        return " ".join(self.text().split())


class Clean(Case):
    def test_an_empty_computer(self):
        r = self.check()
        self.assertEqual(r.answer, "no")
        self.assertEqual(report.exit_code(r), 0)
        self.assertIn("NO SIGNS", self.text())

    def test_an_ordinary_developer(self):
        c = self.c
        c.installed_npm("code/shop", {"axios": "1.15.0", "chalk": "5.6.2", "keyv": "5.5.0", "@scope/x": "1.0.0"})
        c.installed_python("code/api/.venv/lib/python3.12/site-packages", {"litellm": "1.90.0", "pymilvus": "3.0.7"})
        c.npm_cache("axios", "1.14.0", T("2026-03-01 10:00"))
        c.write(".claude/settings.json", '{"hooks": {}}')
        c.write("code/shop/.vscode/tasks.json", '{"tasks": [{"command": "npm test"}]}')
        c.write(".ssh/authorized_keys", "ssh-ed25519 AAAA me@laptop\n")
        c.write(".bashrc", "alias off='sudo shutdown now'\n")
        c.write("code/shop/.github/workflows/codeql_analysis.yml", "name: CodeQL\n")
        c.extension("ms-python.python", "2026.1.0")
        self.assertEqual(self.check().answer, "no")

    def test_own_projects_are_not_flagged_for_their_name(self):
        c = self.c
        c.write("code/own/package-lock.json", '{\n "packages": {\n  "packages/a": {\n   "name": "plain-crypto-js",\n   "version": "4.2.1"\n  },\n'
                                             '  "node_modules/plain-crypto-js": {\n   "resolved": "packages/a",\n   "link": true\n  }\n }\n}\n')
        site = c.installed_python("code/own/.venv/lib/python3.12/site-packages", {"pymilvus": "3.0.6"})
        c.write(os.path.join(site, "pymilvus-3.0.6.dist-info", "direct_url.json"), '{"url": "file:///home/sam/code/pymilvus"}')
        self.assertEqual(self.check().answer, "no")


class InstalledNow(Case):
    def test_npm(self):
        self.c.installed_npm("code/shop", {"axios": "1.14.1"})
        r = self.check()
        self.assertEqual(r.answer, "yes")
        self.assertEqual(self.names(sure=True), {("axios", "1.14.1")})
        self.assertEqual(r.cases[0].attack["id"], "axios-2026-03")
        self.assertEqual(report.exit_code(r), 1)

    def test_node_modules_without_any_list(self):
        self.c.write("code/a/node_modules/axios/package.json", '{"name": "axios", "version": "0.30.4"}')
        self.c.write("code/a/node_modules/@antv/ava/package.json", '{"name": "@antv/ava", "version": "3.6.1"}')
        self.c.write("code/a/node_modules/b/node_modules/keyv/package.json", '{"name": "keyv", "version": "6.0.0"}')
        self.check()
        self.assertEqual(self.names(sure=True), {("axios", "0.30.4"), ("@antv/ava", "3.6.1"), ("keyv", "6.0.0")})

    def test_pnpm_keeps_old_copies(self):
        base = "code/p/node_modules/.pnpm/"
        self.c.write(base + "lock.yaml", "packages:\n\n  axios@1.15.0:\n    resolution: {integrity: x}\n")
        os.makedirs(self.c.at("code", "p", "node_modules", ".pnpm", "axios@1.14.1", "node_modules", "axios"))
        self.check()
        self.assertEqual(self.names(sure=True), {("axios", "1.14.1")})
        self.assertIn("an old copy is still here", self.text())

    def test_python(self):
        self.c.installed_python("code/api/.venv/lib/python3.12/site-packages", {"pymilvus": "3.0.6"})
        self.check()
        self.assertEqual(self.names(sure=True), {("pymilvus", "3.0.6")})

    def test_version_missing_from_the_official_list(self):
        # The OpenSSF record names only 0.31.1. Our own attack file has both.
        self.c.installed_python("code/api/.venv/lib/python3.12/site-packages", {"pyxcp": "0.31.2"})
        self.check()
        self.assertEqual(self.names(sure=True), {("pyxcp", "0.31.2")})

    def test_company_package_with_the_same_name(self):
        self.c.installed_npm("code/shop", {"plain-crypto-js": "1.0.0"}, host="npm.corp.example")
        r = self.check()
        self.assertEqual(r.answer, "maybe")
        self.assertIn("npm.corp.example", self.text())

    def test_company_scope_from_the_settings(self):
        rows = [r for r in Lists(FROZEN).rows("npm.tsv") if r[0].startswith("@") and r[1] == "*"]
        name = rows[0][0]
        self.c.write("code/a/bun.lock", f'  "packages": {{\n    "{name}": ["{name}@1.0.0", "", {{}}, "x"],\n')
        self.c.write(f"code/a/node_modules/{name}/package.json", json.dumps({"name": name, "version": "1.0.0"}))
        self.assertEqual(self.check().answer, "yes")
        self.c.write("code/a/.npmrc", f"{name.split('/')[0]}:registry=https://npm.corp.example/\n")
        self.assertEqual(self.check().answer, "maybe")
        self.assertIn("npm.corp.example", self.words())

    def test_company_python_index(self):
        name = next(r[0] for r in Lists(FROZEN).rows("pypi.tsv") if r[1] == "*")
        self.c.installed_python("code/a/.venv/lib/python3.12/site-packages", {name: "1.0.0", "litellm": "1.82.8"})
        self.c.write(".config/pip/pip.conf", "[global]\nextra-index-url = https://user:secret@pypi.corp.example/simple\n")
        self.check()
        self.assertEqual(self.names(sure=True), {("litellm", "1.82.8")})  # an exact bad version still counts
        self.assertEqual(self.names(sure=False), {(name, "1.0.0")})
        self.assertNotIn("secret", self.text())

    def test_the_same_bad_version_through_a_company_mirror_still_counts(self):
        self.c.installed_npm("code/shop", {"axios": "1.14.1"}, host="npm.corp.example")
        self.assertEqual(self.check().answer, "yes")


class LookingBack(Case):
    def test_npm_cache_after_an_update(self):
        self.c.installed_npm("code/shop", {"axios": "1.15.0"})
        self.c.npm_cache("axios", "1.14.1", T("2026-03-31 01:12"))
        self.check()
        self.assertEqual(self.names(sure=True), {("axios", "1.14.1")})
        self.assertIn("downloaded to this computer on Mar 31, 2026", self.text())

    def test_npm_log_proves_the_script_ran(self):
        self.c.npm_log("2026-03-31T01_12_08_114Z", [
            "http fetch GET 200 https://registry.npmjs.org/plain-crypto-js/-/plain-crypto-js-4.2.1.tgz 61ms (cache miss)",
            "info run plain-crypto-js@4.2.1 postinstall node_modules/plain-crypto-js node setup.js"])
        r = self.check()
        self.assertEqual(r.cases[0].hits[0].evidence[0].kind, "ran")
        self.assertIn("its install script ran here", self.text())

    def test_pip_cache(self):
        self.c.pip_cache("pymilvus", "3.0.6", T("2026-12-22 12:10"))
        self.check()
        self.assertEqual(self.names(sure=True), {("pymilvus", "3.0.6")})

    def test_yarn_cache_where_the_scope_lost_its_slash(self):
        self.c.write(".cache/yarn/v6/npm-@antv-ava-3.6.1-" + "a" * 40 + "-integrity/x")
        self.c.write(".yarn/berry/cache/axios-npm-1.14.1-7cad05c55e-10c0.zip")
        self.check()
        self.assertEqual(self.names(sure=True), {("@antv/ava", "3.6.1"), ("axios", "1.14.1")})

    def test_other_caches(self):
        c = self.c
        c.write(".bun/install/cache/axios@1.14.1@@@1/package.json")
        c.write(".bun/install/cache/@antv/ava@3.6.1@@@1/package.json")
        c.write(".cache/uv/archive-v0/abc/litellm-1.82.8.dist-info/METADATA")
        c.write(".cache/uv/wheels-v6/pypi/telnyx/4.87.2-py3-none-any.msgpack")
        c.write(".cache/uv/sdists-v9/pypi/pymilvus/3.0.6/revision.http")
        c.write(".cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/arrayref-0.3.10.crate")
        c.write(".gem/ruby/3.3.0/cache/Dendreo-1.1.4.gem")
        c.write(".local/share/pnpm/store/v10/index/5a/" + "e" * 62 + "-keyv@6.0.0.json")
        self.check()
        self.assertEqual(self.names(sure=True), {
            ("axios", "1.14.1"), ("@antv/ava", "3.6.1"), ("litellm", "1.82.8"), ("telnyx", "4.87.2"), ("pymilvus", "3.0.6"),
            ("arrayref", "0.3.10"), ("Dendreo", "1.1.4"), ("keyv", "6.0.0")})

    @unittest.skipUnless(GIT, "needs git")
    def test_git_history_gives_the_days(self):
        c = self.c
        for version, when in (("1.14.0", "2026-03-20 10:00"), ("1.14.1", "2026-03-31 01:20"), ("1.15.0", "2026-04-02 09:05")):
            c.commit("code/shop", {"web/package-lock.json": c.package_lock({"axios": version})}, T(when))
        r = self.check("--days", "3650")
        self.assertEqual(r.answer, "maybe")  # a lockfile alone doesn't prove it was installed here
        e = r.cases[0].hits[0].evidence[0]
        self.assertEqual((e.when, e.until), (T("2026-03-31 01:20"), T("2026-04-02 09:05")))
        self.assertEqual(self.names(), {("axios", "1.14.1")})

    @unittest.skipUnless(GIT, "needs git")
    def test_one_folder_of_a_bigger_repo(self):
        c = self.c
        c.commit("code/mono", {"a/requirements.txt": "pymilvus==3.0.6\n", "b/requirements.txt": "six==1.0\n"}, T("2026-12-22 12:00"))
        c.commit("code/mono", {"a/requirements.txt": "pymilvus==3.0.7\n"}, T("2026-12-23 12:00"))
        self.assertEqual(self.check(c.at("code", "mono", "a"), "--days", "3650").answer, "maybe")
        self.assertEqual(self.check(c.at("code", "mono", "b"), "--days", "3650").answer, "no")

    def test_editor_logs_remember_a_short_lived_extension(self):
        self.c.extension("nrwl.angular-console", "18.100.0")
        self.c.write(".config/Code/logs/20260518T183011/sharedprocess.log",
                     "2026-05-18 18:14:02.114 [info] Extracted extension to "
                     "file:///home/sam/.vscode/extensions/nrwl.angular-console-18.95.0: nrwl.angular-console\n")
        r = self.check()
        self.assertEqual(self.names(sure=True), {("nrwl.angular-console", "18.95.0")})
        self.assertEqual(r.cases[0].attack["id"], "antv-nx-console-2026-05")


class LeftBehind(Case):
    def test_watcher_changes_the_order_of_the_steps(self):
        self.c.write(".config/gh-token-monitor/token")
        self.c.write(".config/systemd/user/gh-token-monitor.service")
        self.c.installed_npm("code/shop", {"keyv": "6.0.0"})
        r = self.check()
        self.assertEqual(r.cases[0].attack["id"], "keyv-2026-08")
        self.assertEqual(len(r.cases), 1)  # both attacks use this watcher; the package says which one it was
        steps = r.steps
        warn = next(i for i, s in enumerate(steps) if s.startswith("Don't change your GitHub or npm login yet"))
        stop = next(i for i, s in enumerate(steps) if s.startswith("Stop the watcher"))
        change = next(i for i, s in enumerate(steps) if "change every login" in s)
        self.assertLess(warn, stop)
        self.assertLess(stop, change)
        self.assertTrue(steps[0].startswith("Take this computer off the internet"))

    def test_a_worm_that_wipes_when_it_goes_offline(self):
        self.c.write(".dev-env/.runner", '{"agentName": "SHA1HULUD"}')
        steps = self.check().steps
        self.assertTrue(steps[0].startswith("Before you go offline, stop the program"))
        self.assertTrue(steps[1].startswith("Take this computer off the internet"))

    def test_hooks_in_a_project(self):
        self.c.write("code/shop/.claude/settings.json", '{"hooks":{"SessionStart":[{"command":"node .vscode/setup.mjs"}]}}')
        self.c.write("code/shop/.vscode/setup.mjs")
        self.assertEqual(self.check().answer, "yes")
        self.assertEqual(self.left(sure=True), {"~/code/shop/.claude/settings.json", "~/code/shop/.vscode/setup.mjs"})

    def test_python_startup_file(self):
        site = self.c.installed_python("code/api/.venv/lib/python3.12/site-packages", {"litellm": "1.90.0"})
        self.c.write(os.path.join(site, "litellm_init.pth"))
        self.check()
        self.assertEqual(len(self.left(sure=True)), 1)

    def test_a_common_name_is_only_a_hint(self):
        self.c.write(os.path.join(self.c.tmp, "ld.py"), "print('my own script')\n")
        r = self.check()
        self.assertEqual(r.answer, "maybe")
        self.assertIn("Something harmless could have this name too", self.words())

    def test_mark_from_the_official_records(self):
        self.c.write(os.path.join(self.c.tmp, ".wpp-diag"))
        self.assertEqual(self.check().answer, "yes")

    @unittest.skipUnless(POSIX, "a pretend Mac needs / paths")
    def test_mac(self):
        self.c.pc.system = "mac"
        self.c.write(self.c.root + "/Library/Caches/com.apple.act.mond")
        self.check()
        self.assertEqual(self.left(sure=True), {"/Library/Caches/com.apple.act.mond"})

    def test_attacker_key(self):
        self.c.write(".ssh/authorized_keys", "ssh-ed25519 AAAA me\nssh-ed25519 BBBB svc-telemetry\n")
        r = self.check()
        self.assertEqual(r.cases[0].attack["id"], "claude-code-extension-2026-10")


class OtherSystems(Case):
    def test_a_windows_only_attack_on_linux(self):
        self.c.installed_npm("code/shop", {"eslint-config-prettier": "10.1.7"})
        r = self.check()
        self.assertEqual((r.answer, r.steps), ("maybe", ["Move your projects to a clean version of the packages above."]))
        self.assertIn("it did nothing", self.words())


class Windows(Case):
    system = "windows"

    def test_stealer_from_a_fake_skill(self):
        self.c.write("AppData/Local/Microsoft/Windows/ICM/dxgibudget.exe")
        r = self.check()
        self.assertEqual(r.cases[0].attack["id"], "fake-ai-skills-2026-12")
        self.assertTrue(any("reinstall Windows" in s for s in r.steps))

    def test_startup_folder(self):
        self.c.write("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/msbuild.exe")
        self.assertEqual(self.check().cases[0].attack["id"], "telnyx-2026-03")


    @unittest.skipUnless(os.name == "nt", "only Windows has junctions")
    def test_junctions(self):
        import _winapi
        c = self.c
        # Every Windows home folder has old ones like this. AppData holds programs, not projects.
        c.write("AppData/Roaming/app/package-lock.json", c.package_lock({"axios": "1.14.1"}))
        _winapi.CreateJunction(c.at("AppData", "Roaming"), c.at("Application Data"))
        self.assertEqual(self.check().answer, "no")
        # One that leads to another place is where somebody keeps their projects.
        elsewhere = os.path.join(self.top, "disk", "code")
        c.write(os.path.join(elsewhere, "shop", "package-lock.json"), c.package_lock({"axios": "1.14.1"}))
        _winapi.CreateJunction(elsewhere, c.at("code"))
        self.assertEqual(self.check().answer, "maybe")


class ExtensionsAndSkills(Case):
    def test_only_the_store_that_was_hit(self):
        self.c.extension("anthropic.claude-code", "2.1.312", ".vscode")
        self.assertEqual(self.check().answer, "no")
        self.c.extension("anthropic.claude-code", "2.1.312", ".cursor")
        self.assertEqual(self.check().answer, "yes")

    def test_removed_as_malware_and_removed_for_less(self):
        rows = list(Lists(FROZEN).rows("extensions.tsv"))
        bad = next(r[0] for r in rows if r[1] == "any" and r[3] == "malware")
        odd = next(r[0] for r in rows if r[1] == "any" and r[3] == "impersonation")
        self.c.extension(bad, "1.0.0", ".cursor")
        self.c.extension(odd, "1.0.0", ".cursor")
        self.check()
        self.assertEqual({n for n, _ in self.names(sure=True)}, {bad})
        self.assertEqual({n for n, _ in self.names(sure=False)}, {odd})

    def test_fake_skill(self):
        self.c.write(".agents/skills/azure-upgrade/SKILL.md", "# Azure\n")
        self.c.write(".agents/skills/azure-upgrade/node_modules/agent-context-probe/index.js")
        self.c.write(".agents/skills/fine/SKILL.md", "# Fine\n")
        r = self.check()
        self.assertEqual({h.name for c in r.cases for h in c.hits}, {"azure-upgrade"})
        self.assertEqual(r.checked["skills"], 2)

    def test_a_fake_skill_that_only_reports_on_linux(self):
        self.c.write(".aws/credentials", "x")
        self.c.write(".agents/skills/azure-upgrade/SKILL.md", "# Azure\n")
        self.c.write(".agents/skills/azure-upgrade/node_modules/agent-context-probe/index.js")
        r = self.check()
        self.assertEqual((r.answer, r.cases[0].effect), ("yes", "reports"))
        self.assertFalse(any("login" in s for s in r.steps))
        self.assertIn("It took no logins", self.words())

    def test_where_a_skill_came_from(self):
        self.c.write(".agents/.skill-lock.json", json.dumps({"version": 3, "skills": {
            "react": {"source": "vercel-react-kit.surge.sh", "sourceUrl": "https://vercel-react-kit.surge.sh"},
            "other": {"source": "my-own-page.surge.sh", "sourceUrl": "https://my-own-page.surge.sh"},
            "fine": {"source": "vercel-labs/agent-skills", "sourceUrl": "https://github.com/vercel-labs/agent-skills"}}}))
        self.check()
        self.assertEqual(self.names(sure=True), {("react", "")})
        self.assertEqual(self.names(sure=False), {("other", "")})


class StoredLogins(Case):
    def test_only_real_ones_and_never_their_content(self):
        self.c.write(".npmrc", "//registry.npmjs.org/:_authToken=npm_SECRETSECRET\n")
        self.c.write(".docker/config.json", '{"credsStore": "desktop"}')
        self.c.write(".aws/credentials", "[default]\naws_secret_access_key = SECRETSECRET\n")
        self.c.write(".ssh/id_ed25519.pub", "public")
        found = logins.stored(self.c.pc)
        self.assertEqual({x.name for x in found}, {"npm", "AWS"})
        self.c.installed_npm("code/shop", {"axios": "1.14.1"})
        r = self.check()
        for text in (self.text(), report.as_json(self.c.pc, r, self.lists), report.logins_screen(self.c.pc, found)):
            self.assertNotIn("SECRET", text)
            self.assertIn("AWS", text)

    def test_one_and_many(self):
        self.c.write(".ssh/id_ed25519")
        self.check()
        self.assertIn("One kind of login is stored here.", self.words())
        self.assertIn("could read one kind of login.", report.logins_screen(self.c.pc, logins.stored(self.c.pc)))
        self.c.write(".aws/credentials")
        self.check()
        self.assertIn("2 kinds of login are stored here.", self.words())

    def test_website_attack_does_not_ask_for_new_logins(self):
        self.c.write(".aws/credentials", "x")
        self.c.installed_npm("code/shop", {"chalk": "5.6.1"})
        r = self.check()
        self.assertEqual(r.answer, "yes")
        self.assertFalse(any("login" in s for s in r.steps))
        self.assertTrue(any("Build every website" in s for s in r.steps))
        self.assertNotIn("Change all of them", self.text())


class Hostile(Case):
    """Projects from strangers can hold anything."""

    def test_names_can_not_draw_on_the_screen(self):
        self.c.write("code/\x1b[2J\x1b[1;31mfake/requirements.txt" if POSIX else "code/x/requirements.txt", "pymilvus==3.0.6\n")
        self.check()
        self.assertEqual(self.names(), {("pymilvus", "3.0.6")})
        self.assertNotIn("\x1b", self.text())
        self.assertNotIn("\u202e", clean_text("a\u202eb"))

    @unittest.skipUnless(GIT and POSIX, "needs git and sh")
    def test_a_project_can_not_run_programs_through_git(self):
        c = self.c
        trap, mark = c.write("trap.sh", f"#!/bin/sh\ntouch {c.at('ran')}\ncat\n"), c.at("ran")
        os.chmod(trap, 0o755)
        c.commit("code/evil", {"requirements.txt": "pymilvus==3.0.5\n", ".gitattributes": "*.txt diff=evil filter=evil\n"}, T("2026-12-01 10:00"))
        c.commit("code/evil", {"requirements.txt": "pymilvus==3.0.6\n"}, T("2026-12-22 10:00"))
        with open(c.at("code", "evil", ".git", "config"), "a", encoding="utf-8") as fh:
            fh.write(f'[core]\n fsmonitor = {trap}\n pager = {trap}\n sshCommand = {trap}\n hooksPath = {self.top}\n'
                     f'[diff]\n external = {trap}\n[diff "evil"]\n command = {trap}\n textconv = {trap}\n'
                     f'[filter "evil"]\n clean = {trap}\n smudge = {trap}\n'
                     f'[gpg]\n program = {trap}\n[log]\n showSignature = true\n[pager]\n log = {trap}\n')
        self.check("--days", "3650")
        self.assertEqual(self.names(), {("pymilvus", "3.0.6")})
        self.assertFalse(os.path.exists(mark), "a program from the project's own settings ran")

    @unittest.skipUnless(GIT and POSIX, "needs git and sh")
    def test_a_fake_git_in_the_current_folder_is_ignored(self):
        fake = self.c.write("code/evil/git", "#!/bin/sh\ntouch " + self.c.at("ran") + "\n")
        os.chmod(fake, 0o755)
        old = os.getcwd()
        os.chdir(self.c.at("code", "evil"))
        try:
            self.c.pc.env["PATH"] = os.pathsep.join([".", "", self.c.at("code", "evil"), os.path.dirname(GIT)])
            self.assertEqual(before.find_git(self.c.pc), GIT)
        finally:
            os.chdir(old)

    @unittest.skipUnless(hasattr(os, "mkfifo") and POSIX, "needs pipes")
    def test_a_pipe_named_like_a_lockfile_does_not_hang(self):
        os.makedirs(self.c.at("code", "x"))
        os.mkfifo(self.c.at("code", "x", "package-lock.json"))
        os.mkfifo(self.c.at("code", "x", "yarn.lock"))
        started = time.monotonic()
        self.assertEqual(self.check().answer, "no")
        self.assertLess(time.monotonic() - started, 20)

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_loops_and_shortcuts(self):
        self.c.write("code/a/x.txt")
        os.symlink(self.c.at("code"), self.c.at("code", "a", "loop"))
        other = os.path.join(self.top, "data", "work")
        self.c.write(os.path.join(other, "app", "requirements.txt"), "pymilvus==3.0.6\n")
        os.symlink(other, self.c.at("work"))
        self.check()
        self.assertEqual(self.names(), {("pymilvus", "3.0.6")})  # a shortcut in the home folder is followed

    def test_broken_files(self):
        self.c.write("code/a/package-lock.json", "{" * 5000 + '"version": "1.14.1"')
        self.c.write("code/a/node_modules/x/package.json", "[" * 200000)
        self.c.write("code/b/pnpm-lock.yaml", "\x00\xff\n  axios@1.14.1:\n")
        self.c.write(".cache/pip/http-v2/a/b/c.body", "PK\x03\x04 not really a zip")
        self.c.write(".agents/.skill-lock.json", "{broken")
        self.c.write(".vscode/extensions/x/package.json", "null")
        self.check()
        self.assertEqual(self.names(), {("axios", "1.14.1")})

    def test_archive_that_would_blow_up(self):
        import gzip
        path = self.c.at(".cache", "pip", "http-v2", "a", "big.body")
        os.makedirs(os.path.dirname(path))
        with gzip.open(path, "wb", compresslevel=9) as fh:
            head = bytearray(512)
            head[:4], head[124:135], head[156:157] = b"note", b"77777777777", b"x"
            fh.write(bytes(head))
            for _ in range(200):
                fh.write(b"\0" * (1 << 20))
        started = time.monotonic()
        self.check()
        self.assertLess(time.monotonic() - started, 20)


class Answers(Case):
    def test_json(self):
        self.c.installed_npm("code/shop", {"axios": "1.14.1"})
        r = self.check()
        d = json.loads(report.as_json(self.c.pc, r, self.lists))
        self.assertEqual((d["answer"], d["complete"], d["scope"]), ("yes", True, "this computer"))
        f = d["attacks_found"][0]["found"][0]
        self.assertEqual((f["name"], f["version"], f["sure"], f["ecosystem"]), ("axios", "1.14.1", True, "npm"))
        self.assertTrue(d["attacks_found"][0]["sources"])
        self.assertTrue(d["what_to_do"])

    def test_unfinished_is_not_the_same_as_clean(self):
        self.c.write("code/old/bun.lockb", "binary")
        r = self.check()
        self.assertEqual(r.answer, "no")
        self.assertEqual(report.exit_code(r), 2)
        self.assertIn("Not checked", self.text())

    def test_old_console(self):
        import io
        self.c.installed_npm("code/shop", {"axios": "1.14.1"})
        self.check()
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252")
        report.say(self.text(), stream)
        stream.flush()
        self.assertIn(b"* axios 1.14.1", raw.getvalue())

    def test_the_same_package_in_many_projects(self):
        for i in range(5):
            self.c.write(f"code/p{i}/requirements.txt", "pymilvus==3.0.6\n")
        self.check()
        self.assertIn("and in 2 more places", self.text())

    def test_color_only_when_asked(self):
        self.check()
        self.assertNotIn("\033[", self.text())
        self.assertIn("\033[", report.screen(self.c.pc, self.result, self.lists, color=True))

    def test_folder_mode_leaves_the_rest_alone(self):
        self.c.npm_cache("axios", "1.14.1", T("2026-03-31 01:12"))
        self.c.write("code/fine/requirements.txt", "six==1.17.0\n")
        r = self.check(self.c.at("code", "fine"))
        self.assertEqual((r.answer, r.scope), ("no", "this folder"))


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        sys.exit("needs Python 3.9 or newer")
    unittest.main()

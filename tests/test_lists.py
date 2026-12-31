"""The lists that ship, how they are updated, and what the daily job refuses to publish."""

import hashlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

from pretend import Pretend
from amihacked import lists
from amihacked.names import ECOSYSTEMS, clean_name

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import update_data  # noqa: E402

FROZEN = os.path.join(HERE, "lists")
SHIPPED = os.path.exists(os.path.join(lists.BUNDLED, "manifest.json"))


@unittest.skipUnless(SHIPPED, "the daily job has not filled the lists yet")
class Shipped(unittest.TestCase):
    """Loose checks on the live lists, so that a normal day's change never fails them."""

    @classmethod
    def setUpClass(cls):
        cls.lists = lists.Lists(lists.BUNDLED)

    def test_complete(self):
        lists._check_manifest(self.lists.manifest)
        for name, want in self.lists.manifest["sha256"].items():
            with open(os.path.join(lists.BUNDLED, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), want, name)
        self.assertGreater(self.lists.packages, 90000)

    def test_every_row_can_be_read(self):
        for eco in ECOSYSTEMS:
            for row in self.lists.rows(f"{eco}.tsv"):
                self.assertIn(len(row), (3, 4, 5), row)
                self.assertTrue(row[0] and row[1] and row[2].startswith("MAL-"), row)
                self.assertEqual(clean_name(eco, row[0]), row[0])
                if len(row) == 5:
                    self.assertIn(row[4], self.lists.by_id, row)

    def test_famous_attacks_are_there(self):
        known = [("npm", "axios", "1.14.1"), ("npm", "keyv", "6.0.0"), ("pypi", "litellm", "1.82.8"),
                 ("pypi", "pymilvus", "3.0.6"), ("pypi", "pyxcp", "0.31.2"), ("crates", "arrayref", "0.3.10")]
        self.assertEqual([x for x in known if not lists.lookup(self.lists, *x)], [])

    def test_no_popular_package_is_bad_as_a_whole(self):
        for eco, names in update_data.known_good().items():
            for row in self.lists.rows(f"{eco}.tsv"):
                if row[0] in names:
                    self.assertNotIn("*", row[1].split(" "), row)
                    self.assertFalse(any(t.startswith(">=") and "<" not in t for t in row[1].split(" ")), row)

    def test_old_fsevents_is_left_out(self):
        self.assertEqual(lists.lookup(self.lists, "npm", "fsevents", "1.2.9"), [])


class AttackFiles(unittest.TestCase):
    def test_all_valid(self):
        self.assertGreaterEqual(len(update_data.read_attacks()), 20)

    def test_mistakes_are_named(self):
        good = {"id": "x-2026-01", "title": "x", "date": "2026-01-01", "what": "x", "effect": "steals", "sources": ["https://a.example"]}
        self.assertEqual(update_data.check_attack(good, "x-2026-01.json"), "")
        for change, word in (({"effect": "bad"}, "effect"), ({"sources": []}, "source"), ({"date": "Jan 1"}, "date"),
                             ({"extra": 1}, "unknown"), ({"packages": {"npm": {"a": []}}}, "versions"),
                             ({"packages": {"cobol": {"a": ["1"]}}}, "ecosystem"),
                             ({"leftovers": [{"path": "C:\\x", "what": "x"}]}, "path"),
                             ({"leftovers": [{"path": "~/x"}]}, "what"),
                             ({"leftovers": [{"path": "~/x", "what": "x", "contains": "("}]}, "pattern")):
            self.assertIn(word, update_data.check_attack({**good, **change}), change)


class Updater(unittest.TestCase):
    def test_versions_and_ranges(self):
        spec = update_data.spec_of
        self.assertEqual(spec({"versions": ["2.0", "1.0"]}), "1.0 2.0")
        self.assertEqual(spec({"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}), "*")
        self.assertEqual(spec({"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}]}), ">=1.0.0<1.2.0")
        self.assertEqual(spec({"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "3"}]}]}), "<=3")
        self.assertEqual(spec({"ranges": [{"type": "SEMVER", "events": [{"introduced": "9.9.9"}]}], "versions": ["9.9.9"]}), ">=9.9.9 9.9.9")

    def test_a_popular_package_marked_bad_as_a_whole_is_held_back(self):
        rows = {"npm": [("react", "*", "MAL-1", "", ""), ("react-dom", ">=1.0.0", "MAL-2", "", ""),
                        ("axios", "1.14.1", "MAL-3", "", ""), ("evil", "*", "MAL-4", "", "")], "pypi": []}
        held = update_data.hold_back(rows, {"npm": {"react", "react-dom", "axios"}, "pypi": set()})
        self.assertEqual([r[0] for r in rows["npm"]], ["axios", "evil"])
        self.assertEqual(len(held), 2)
        many = {"npm": [(f"p{i}", "*", "MAL-1", "", "") for i in range(50)], "pypi": []}
        with self.assertRaises(update_data.SourceError):
            update_data.hold_back(many, {"npm": {f"p{i}" for i in range(50)}, "pypi": set()})

    def test_places_worth_checking(self):
        hp = update_data.host_path
        self.assertEqual(hp("$HOME/.x/run.sh"), "~/.x/run.sh")
        self.assertEqual(hp("/tmp/.mark"), "$TMP/.mark")
        self.assertEqual(hp("%TEMP%\\a\\b.exe"), "$TMP/a/b.exe")
        for p in ("index.js", "node_modules/x/index.js", "~/.local/lib/<random name>/x", "/tmp/", "~"):
            self.assertEqual(hp(p), "", p)

    def test_microsofts_list(self):
        text = "| Extension Identifier | Removal Date | Type |\n|---|---|---|\n| a.b | 12/30/2026 | Malware |\n| c.d | 1/2/2026 | Owner request |\n"
        self.assertEqual(update_data.read_removed(text), {"a.b": ("2026-12-30", ["malware"])})
        with self.assertRaises(update_data.SourceError):
            update_data.read_removed("| a.b | sometime | Malware |\n")

    def test_a_list_that_shrinks_is_refused(self):
        old = update_data.read_old
        update_data.read_old = lambda name: "x\n" * 100000
        try:
            with self.assertRaises(update_data.SourceError):
                update_data.describe({"npm.tsv": "x\n" * 80000})
        finally:
            update_data.read_old = old


class Updates(unittest.TestCase):
    """A small web server stands in for GitHub."""

    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="amihacked-test-")
        self.addCleanup(shutil.rmtree, self.top, True)
        self.web = os.path.join(self.top, "web")
        shutil.copytree(FROZEN, self.web)
        self.pc = Pretend(self.top).pc
        handler = type("Quiet", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
        web = self.web
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), lambda *a: handler(*a, directory=web))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.old = lists.REMOTE, lists.BUNDLED, os.environ.get("no_proxy")
        lists.REMOTE = f"http://127.0.0.1:{self.server.server_port}/"
        lists.BUNDLED = os.path.join(self.top, "nothing")
        os.environ["no_proxy"] = "127.0.0.1"
        self.addCleanup(self.restore)
        self.manifest("2027-01-01T00:00:00Z")

    def restore(self):
        lists.REMOTE, lists.BUNDLED = self.old[:2]
        if self.old[2] is None:
            os.environ.pop("no_proxy", None)
        else:
            os.environ["no_proxy"] = self.old[2]

    def manifest(self, built, **extra):
        path = os.path.join(self.web, "manifest.json")
        with open(path, encoding="utf-8") as fh:
            m = json.load(fh)
        m["built"] = built
        m["counts"]["npm"] = 85000
        for name in m["sha256"]:
            with open(os.path.join(self.web, name), "rb") as fh:
                m["sha256"][name] = hashlib.sha256(fh.read()).hexdigest()
        m["sha256"].update(extra)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(m, fh)

    def test_download_then_reuse_then_update(self):
        got, _ = lists.open_lists(self.pc)
        self.assertEqual(got.built, "2027-01-01T00:00:00Z")
        self.assertTrue(lists.lookup(got, "npm", "axios", "1.14.1"))
        with open(os.path.join(self.web, "npm.tsv"), "a", encoding="utf-8") as fh:
            fh.write("brand-new\t1.0.0\tMAL-2027-1\t2027-01-02\n")
        self.manifest("2027-01-02T00:00:00Z")
        got, _ = lists.open_lists(self.pc)
        self.assertTrue(lists.lookup(got, "npm", "brand-new"))
        store = os.path.join(self.pc.cache_home, "amihacked")
        self.assertEqual(os.listdir(store), ["lists-20270102000000"])  # the old copy is gone

    def test_a_damaged_download_is_thrown_away(self):
        lists.open_lists(self.pc)
        self.manifest("2027-01-03T00:00:00Z", **{"npm.tsv": "0" * 64})
        got, _ = lists.open_lists(self.pc)
        self.assertEqual(got.built, "2027-01-01T00:00:00Z")

    def test_no_internet(self):
        lists.open_lists(self.pc)
        self.server.shutdown()
        self.server.server_close()
        got, _ = lists.open_lists(self.pc)
        self.assertEqual(got.built, "2027-01-01T00:00:00Z")

    def test_old_lists_come_with_a_warning(self):
        self.manifest("2026-01-01T00:00:00Z")
        _, warning = lists.open_lists(self.pc)
        self.assertIn("days old", warning)


if __name__ == "__main__":
    unittest.main()

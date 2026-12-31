"""The npx starter, and the version numbers that have to agree."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import pretend  # noqa: F401
import amihacked

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NODE = shutil.which("node")


def load(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class Versions(unittest.TestCase):
    def test_all_the_same(self):
        self.assertEqual(json.loads(load("package.json"))["version"], amihacked.__version__)
        self.assertEqual(json.loads(load(".claude-plugin", "plugin.json"))["version"], amihacked.__version__)

    def test_readme_names_every_attack(self):
        text = load("README.md")
        for fn in os.listdir(os.path.join(ROOT, "attacks")):
            title = json.loads(load("attacks", fn))["title"]
            self.assertIn(title, text, "run: python tools/update_data.py")

    def test_the_skill_has_no_scripts(self):
        self.assertEqual(os.listdir(os.path.join(ROOT, "skills", "am-i-hacked")), ["SKILL.md"])
        self.assertTrue(re.match(r"---\nname: am-i-hacked\ndescription: .{50,1000}\n", load("skills", "am-i-hacked", "SKILL.md")))


@unittest.skipUnless(NODE, "needs Node")
class Starter(unittest.TestCase):
    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="amihacked-test-")
        self.addCleanup(shutil.rmtree, self.top, True)

    def start(self, path, *args, cwd=None):
        env = dict(os.environ, PATH=path)
        env.pop("Path", None)
        return subprocess.run([NODE, os.path.abspath(os.path.join(ROOT, "bin", "amihacked.js")), *args], env=env,
                              cwd=cwd or self.top, capture_output=True, text=True, timeout=120)

    def test_does_not_wake_up_a_python_startup_file(self):
        """litellm 1.82.8 and others hid in a .pth file that runs with every Python program."""
        venv = os.path.join(self.top, "venv")
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", venv], check=True)
        bin_dir = os.path.join(venv, "Scripts" if os.name == "nt" else "bin")
        python = os.path.join(bin_dir, "python.exe" if os.name == "nt" else "python3")
        site = subprocess.run([python, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                              capture_output=True, text=True, check=True).stdout.strip()
        mark = os.path.join(self.top, "woke-up")
        with open(os.path.join(site, "litellm_init.pth"), "w", encoding="utf-8") as fh:
            fh.write(f"import pathlib; pathlib.Path({mark!r}).write_text('harmless')\n")
        subprocess.run([python, "-c", "pass"], check=True)
        self.assertTrue(os.path.exists(mark), "the trap itself doesn't work")
        os.remove(mark)
        r = self.start(bin_dir, "--version")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, f"amihacked {amihacked.__version__}"), r.stderr)
        self.assertFalse(os.path.exists(mark), "starting amihacked ran the startup file")

    @unittest.skipIf(os.name == "nt", "needs sh")
    def test_a_fake_python_in_the_current_folder_is_ignored(self):
        fake = os.path.join(self.top, "python3")
        mark = os.path.join(self.top, "ran")
        with open(fake, "w", encoding="utf-8") as fh:
            fh.write(f"#!/bin/sh\ntouch {mark}\n")
        os.chmod(fake, 0o755)
        r = self.start(os.pathsep.join([".", self.top]), "--version", cwd=self.top)
        self.assertEqual(r.returncode, 2)
        self.assertIn("needs Python", r.stderr)
        self.assertFalse(os.path.exists(mark))


if __name__ == "__main__":
    unittest.main()

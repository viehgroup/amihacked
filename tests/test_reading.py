"""Names, versions, download addresses and every lockfile format."""

import unittest

import pretend  # noqa: F401  (sets the import path)
from amihacked import locks
from amihacked.names import clean_name, from_folder, from_name_at_version, from_npm_url, from_python_file, matches


def read(filename, text):
    r = locks.reader_for(filename)
    return [tuple(f)[:3] for f in (r.feed(line) for line in text.splitlines()) if f]


class Names(unittest.TestCase):
    def test_same_package_different_spelling(self):
        self.assertEqual(clean_name("pypi", "Zope.Interface"), "zope-interface")
        self.assertEqual(clean_name("crates", "proc_macro1"), "proc-macro1")
        self.assertEqual(clean_name("npm", "JSONStream"), "JSONStream")

    def test_exact_versions(self):
        self.assertTrue(matches("npm", "1.14.1", "0.30.4 1.14.1"))
        self.assertIsNone(matches("npm", "1.14.0", "0.30.4 1.14.1"))
        self.assertTrue(matches("pypi", "1.0", "1.0.0"))
        self.assertTrue(matches("pypi", "2.0rc1", "2.0.0-rc.1"))
        self.assertIsNone(matches("pypi", "1.10", "1.1"))

    def test_ranges(self):
        self.assertTrue(matches("npm", "1.2.10", ">=1.0.0<1.2.11"))
        self.assertIsNone(matches("npm", "1.2.11", ">=1.0.0<1.2.11"))
        self.assertTrue(matches("npm", "2.0.28", ">=2.0.27<=2.0.28"))
        self.assertIsNone(matches("npm", "2.0.0-beta.1", ">=2.0.0"))
        self.assertTrue(matches("npm", "100.0.0", ">=99.0.0"))

    def test_every_version_is_marked_as_such(self):
        self.assertEqual(tuple(matches("npm", "4.2.1", "* 4.2.0 4.2.1")), (True, True))
        self.assertEqual(tuple(matches("npm", "9.9.9", "* 4.2.0 4.2.1")), (False, True))

    def test_npm_placeholder_is_harmless(self):
        self.assertIsNone(matches("npm", "0.0.1-security", "*"))
        self.assertIsNone(matches("npm", "0.0.1-security.0", "* 0.0.1-security.0"))

    def test_npm_addresses(self):
        self.assertEqual(from_npm_url("https://registry.npmjs.org/@a/b/-/b-1.2.3.tgz#x")[:2], ("@a/b", "1.2.3"))
        self.assertEqual(from_npm_url("https://art.corp.dev/api/npm/all/@a%2fb/-/b-2.0.0-rc.1.tgz"),
                         ("@a/b", "2.0.0-rc.1", "art.corp.dev"))
        self.assertIsNone(from_npm_url("https://registry.npmjs.org/axios"))
        self.assertIsNone(from_npm_url("https://[broken/-/x-1.0.0.tgz"))

    def test_file_and_folder_names(self):
        self.assertEqual(from_python_file("pymilvus-3.0.6-py3-none-any.whl"), ("pymilvus", "3.0.6"))
        self.assertEqual(from_python_file("python-dateutil-2.8.2.tar.gz"), ("python-dateutil", "2.8.2"))
        self.assertEqual(from_folder("zope.interface-6.0.dist-info"), ("zope.interface", "6.0"))
        self.assertEqual(from_folder("sha-1-0.10.0.crate"), ("sha-1", "0.10.0"))
        self.assertEqual(from_folder("nokogiri-1.15.4-x86_64-linux.gem"), ("nokogiri", "1.15.4"))
        self.assertEqual(from_name_at_version("@babel+core@7.0.0_react@18.0.0"), ("@babel/core", "7.0.0"))
        self.assertEqual(from_name_at_version("/react-dom@18.0.0(react@18.0.0)"), ("react-dom", "18.0.0"))
        self.assertIsNone(from_name_at_version("node_modules"))


class Lockfiles(unittest.TestCase):
    def test_package_lock(self):
        text = '''{
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "packages/own": {
      "name": "own",
      "version": "9.9.9"
    },
    "node_modules/own": {
      "resolved": "packages/own",
      "link": true
    },
    "node_modules/a/node_modules/string-width-cjs": {
      "name": "string-width",
      "version": "4.2.3",
      "engines": {
        "node": ">=8"
      }
    },
    "node_modules/axios": {
      "version": "1.14.1",
      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz"
    }
'''
        self.assertEqual(set(read("package-lock.json", text)),
                         {("npm", "string-width", "4.2.3"), ("npm", "axios", "1.14.1")})

    def test_old_package_lock(self):
        text = '''{
  "dependencies": {
    "axios": {
      "version": "1.14.1",
      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz",
      "requires": {
        "form-data": "^4.0.0"
'''
        self.assertEqual(read("package-lock.json", text), [("npm", "axios", "1.14.1")])

    def test_yarn_1(self):
        text = '''"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"

"@scope/a@^1.0.0", "@scope/a@^1.1.0":
  version "1.1.0"
  resolved "https://registry.yarnpkg.com/@scope/a/-/a-1.1.0.tgz#abc"

"eslint-plugin-react-internal@link:./scripts/eslint-rules":
  version "0.0.0"
'''
        self.assertEqual(set(read("yarn.lock", text)), {("npm", "string-width", "4.2.3"), ("npm", "@scope/a", "1.1.0")})

    def test_yarn_4(self):
        text = '''"axios@npm:^1.0.0":
  version: 1.14.1
  resolution: "axios@npm:1.14.1"

"demo@workspace:.":
  version: 0.0.0-use.local
  resolution: "demo@workspace:."
'''
        self.assertEqual(read("yarn.lock", text), [("npm", "axios", "1.14.1")])

    def test_pnpm(self):
        text = """importers:

  .:
    dependencies:
      axios:
        specifier: ^1.0.0
        version: 1.14.1

packages:

  axios@1.14.1:
    resolution: {integrity: sha512-x}
  '@babel/core@7.0.0':
    resolution: {integrity: sha512-x}
  /old-style@1.0.0(react@18.0.0):
  /older/2.0.0_react@17.0.0:
  /@scope/older/3.0.0:
"""
        self.assertEqual({f[1:] for f in read("pnpm-lock.yaml", text)},
                         {("axios", "1.14.1"), ("@babel/core", "7.0.0"), ("old-style", "1.0.0"), ("older", "2.0.0"),
                          ("@scope/older", "3.0.0")})

    def test_bun(self):
        text = '''  "packages": {
    "axios": ["axios@1.14.1", "", {}, "sha512-x"],
    "own": ["own@workspace:packages/own"],
    "@a/b": ["@a/b@1.0.0", "https://npm.corp.dev/", {}, "sha512-x"],
'''
        self.assertEqual({f[1:] for f in read("bun.lock", text)}, {("axios", "1.14.1"), ("@a/b", "1.0.0")})

    def test_python_formats(self):
        uv = '''[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "pymilvus"
version = "3.0.6"
source = { registry = "https://pypi.org/simple" }
'''
        self.assertEqual(read("uv.lock", uv), [("pypi", "pymilvus", "3.0.6")])
        self.assertEqual(read("poetry.lock", '[[package]]\nname = "litellm"\nversion = "1.82.8"\n'),
                         [("pypi", "litellm", "1.82.8")])
        self.assertEqual(read("requirements-dev.txt", "pymilvus==3.0.6  # x\nfoo[bar] == 1.0\n#axios==1\nbaz>=1\n"),
                         [("pypi", "pymilvus", "3.0.6"), ("pypi", "foo", "1.0")])
        self.assertEqual(read("Pipfile.lock", '        "pymilvus": {\n            "version": "==3.0.6"\n'),
                         [("pypi", "pymilvus", "3.0.6")])

    def test_other_languages(self):
        cargo = '''[[package]]
name = "demo"
version = "0.1.0"

[[package]]
name = "arrayref"
version = "0.3.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''
        self.assertEqual(read("Cargo.lock", cargo), [("crates", "arrayref", "0.3.10")])
        gem = "PATH\n  remote: .\n  specs:\n    own (1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    Dendreo (1.1.3)\n      rack (>= 1)\n"
        self.assertEqual(read("Gemfile.lock", gem), [("rubygems", "Dendreo", "1.1.3")])
        self.assertEqual(read("go.sum", "example.com/a v1.0.0 h1:x=\nexample.com/b v1.0.0/go.mod h1:x=\n"),
                         [("go", "example.com/a", "v1.0.0")])
        self.assertEqual(read("composer.lock", '"name": "a/b",\n"version": "v1.0.0",\n'), [("packagist", "a/b", "v1.0.0")])

    def test_only_real_lockfile_names(self):
        for name in ("package-lock.json", "uv.lock", "requirements.txt", "dev-requirements.txt", "requirements_ci.txt"):
            self.assertTrue(locks.is_lockfile(name), name)
        for name in ("package.json", "notes.txt", ".package-lock.json", "my-package-lock.json.bak"):
            self.assertFalse(locks.is_lockfile(name), name)


class Diffs(unittest.TestCase):
    def feed(self, text):
        r = locks.DiffReader()
        return [(p, s, f.name, f.version) for line in text.splitlines(True) for p, s, f in r.feed(line)]

    def test_version_change_with_the_name_outside_the_change(self):
        got = self.feed('''diff --git a/web/package-lock.json b/web/package-lock.json
index 1..2 100644
--- a/web/package-lock.json
+++ b/web/package-lock.json
@@ -3,8 +3,8 @@
     "node_modules/axios": {
-      "version": "1.14.0",
-      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.0.tgz",
+      "version": "1.14.1",
+      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz",
''')
        self.assertIn(("web/package-lock.json", "+", "axios", "1.14.1"), got)
        self.assertIn(("web/package-lock.json", "-", "axios", "1.14.0"), got)
        self.assertNotIn(("web/package-lock.json", "+", "axios", "1.14.0"), got)

    def test_uv_lock_where_only_the_version_line_changes(self):
        got = self.feed('''diff --git a/uv.lock b/uv.lock
--- a/uv.lock
+++ b/uv.lock
@@ -1,4 +1,4 @@
 [[package]]
 name = "pymilvus"
-version = "3.0.5"
+version = "3.0.6"
 source = { registry = "https://pypi.org/simple" }
''')
        self.assertEqual(sorted(got), [("uv.lock", "+", "pymilvus", "3.0.6"), ("uv.lock", "-", "pymilvus", "3.0.5")])

    def test_a_removed_line_that_looks_like_a_header(self):
        got = self.feed('''diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,2 +1,2 @@
--- old comment
+pymilvus==3.0.6
''')
        self.assertEqual(got, [("requirements.txt", "+", "pymilvus", "3.0.6")])


if __name__ == "__main__":
    unittest.main()

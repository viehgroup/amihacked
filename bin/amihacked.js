#!/usr/bin/env node
"use strict";
// Starts amihacked with the Python that is already on this computer.
//
// -I and -S stop Python from loading its startup files. Some of the attacks this looks for
// hide exactly there, and would run again the moment any Python program starts.

const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const windows = process.platform === "win32";
const root = path.join(__dirname, "..");
const start =
  "import sys; sys.path.insert(0, sys.argv.pop(1)); " +
  "from amihacked.cli import main; sys.exit(main(sys.argv[1:]))";
const names = windows ? ["py.exe", "python.exe", "python3.exe"] : ["python3", "python"];

// Look in PATH only, never in the current folder: a stranger's project could hold a fake python.
function candidates() {
  const here = path.resolve(process.cwd());
  const folders = (process.env.PATH || process.env.Path || "")
    .split(path.delimiter)
    .map((d) => d.replace(/^"|"$/g, ""))
    .filter((d) => d && path.isAbsolute(d) && path.resolve(d) !== here);
  const out = [];
  for (const name of names) {
    for (const folder of folders) {
      const file = path.join(folder, name);
      if (fs.existsSync(file)) out.push(file);
    }
  }
  return out;
}

function flags(file) {
  return (path.basename(file) === "py.exe" ? ["-3"] : []).concat(["-I", "-S"]);
}

const good = candidates().find((file) => {
  const r = spawnSync(file, flags(file).concat(["-c", "import sys; print(sys.version_info >= (3, 9))"]), {
    encoding: "utf8",
    timeout: 20000,
    windowsHide: true,
  });
  return r.status === 0 && r.stdout.trim() === "True";
});

if (!good) {
  console.error("amihacked needs Python 3.9 or newer. Get it from https://www.python.org/downloads/ and try again.");
  process.exit(2);
}

const run = spawnSync(good, flags(good).concat(["-c", start, root], process.argv.slice(2)), { stdio: "inherit" });
process.exit(run.status === null ? 2 : run.status);

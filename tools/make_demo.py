"""Draw assets/demo.svg from the tool's real answer about a pretend computer.

    python tools/make_demo.py

The computer is built by tests/pretend.py out of harmless text files. The answer is not edited.
"""

import calendar
import os
import random
import re
import shutil
import sys
import tempfile
import time
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tests"))

from pretend import Pretend  # noqa: E402
from amihacked import cli, report  # noqa: E402

COLUMNS, SIZE, LINE = 90, 13.5, 19.5
CELL = SIZE * 0.602
WIDTH = round(COLUMNS * CELL + 40)
VISIBLE = 31
COMMAND = "npx --allow-git=root github:viehgroup/amihacked"
COLORS = {31: "#ff7b72", 32: "#3fb950", 33: "#e3b341", 30: "#0d1117", 97: "#ffffff"}
FILLS = {41: "#da3633", 42: "#3fb950", 43: "#e3b341"}
FONT = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace"


def at(text: str) -> int:
    return calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M"))


def pretend_answer() -> str:
    os.environ["TZ"] = "UTC"
    if hasattr(time, "tzset"):
        time.tzset()
    top = tempfile.mkdtemp(prefix="amihacked-demo-")
    try:
        c = Pretend(top)
        rng = random.Random(7)
        with open(os.path.join(HERE, "popular_npm.txt"), encoding="utf-8") as fh:
            names = [ln.strip() for ln in fh if ln.strip() and ln[0] not in "#@"]
        bad = {"axios", "plain-crypto-js", "keyv", "chalk", "debug"}
        for i in range(40):
            picks = [n for n in rng.sample(names, rng.randint(60, 260)) if n not in bad]
            c.write(f"code/project-{i:02d}/package-lock.json", c.package_lock({n: "1.0.0" for n in picks}))
        c.npm_cache("axios", "1.14.1", at("2026-03-31 01:12"))
        c.npm_log("2026-03-31T01_12_08_114Z", [
            "http fetch GET 200 https://registry.npmjs.org/axios/-/axios-1.14.1.tgz 88ms (cache miss)",
            "info run plain-crypto-js@4.2.1 postinstall node_modules/plain-crypto-js node setup.js"])
        for version, when in (("1.14.0", "2026-03-20 10:00"), ("1.14.1", "2026-03-31 01:20"), ("1.15.0", "2026-04-02 09:05")):
            extra = {"plain-crypto-js": "4.2.1"} if version == "1.14.1" else {}
            c.commit("code/shop", {"package-lock.json": c.package_lock({"axios": version, "express": "5.1.0", **extra})}, at(when))
        c.write(c.root + "/Library/Caches/com.apple.act.mond", when=at("2026-03-31 01:12"))
        c.write(".npmrc", "//registry.npmjs.org/:_authToken=x\n")
        c.write(".config/gh/hosts.yml")
        c.write(".ssh/id_ed25519")
        c.write(".aws/credentials")
        c.write(".claude/.credentials.json", '{"claudeAiOauth": {}}')
        args = cli.parser().parse_args(["--offline", "--days", "3650"])
        result, lists = cli.check(c.pc, args, lambda s: None)
        return report.screen(c.pc, result, lists, color=True, width=COLUMNS)
    finally:
        shutil.rmtree(top, ignore_errors=True)


def spans(line: str):
    """Split a line with terminal colors into (column, text, codes)."""
    codes, col = (), 0
    for part in re.split(r"(\033\[[\d;]*m)", line):
        m = re.match(r"\033\[([\d;]*)m", part)
        if m:
            codes = tuple(int(x) for x in m.group(1).split(";") if x and x != "0")
        elif part:
            for piece in re.split(r"([●□]| {2,})", part):  # wide gaps apart, or the browser closes them
                if piece:
                    yield col, piece, codes
                    col += len(piece)


def draw_line(line: str, y: float) -> str:
    out = []
    for col, text, codes in spans(line):
        x = 20 + col * CELL
        fill = next((COLORS[c] for c in codes if c in COLORS), "#8b949e" if 2 in codes else "#e6edf3")
        back = next((FILLS[c] for c in codes if c in FILLS), "")
        if back:
            out.append(f'<rect x="{x:.1f}" y="{y - SIZE - 0.5:.1f}" width="{len(text) * CELL:.1f}" height="{LINE - 1:.1f}" rx="3" fill="{back}"/>')
        lead = len(text) - len(text.lstrip(" "))
        body = text.strip(" ")
        if not body:
            continue
        x += lead * CELL
        weight = ' font-weight="700"' if 1 in codes else ""
        out.append(f'<text x="{x:.1f}" y="{y:.1f}" textLength="{len(body) * CELL:.1f}" fill="{fill}"{weight}>{escape(body)}</text>')
    return "".join(out)


def picture(answer: str) -> str:
    lines = answer.rstrip("\n").split("\n")
    top, first = 41, 56  # where the text area starts, and the baseline of its first row
    height = round(top + VISIBLE * LINE + 14)
    total = 26.0

    def t(sec: float) -> str:
        return f"{sec / total:.4f}"

    rows = 1 + len(lines)
    body = "".join(draw_line(ln, first + (i + 1) * LINE) for i, ln in enumerate(lines))
    scroll = max(0, rows - VISIBLE)
    half, full = round(scroll * 0.6) * LINE, scroll * LINE
    end = top + rows * LINE
    typed, steps = len(COMMAND) * CELL, len(COMMAND)
    typing = ";".join(f"{typed * i / steps:.1f}" for i in range(steps + 1))
    times = ";".join(t(0.3 + 1.5 * i / steps) for i in range(steps + 1))
    left = f"{20 + 2 * CELL:.1f}"
    label = ("amihacked answers YES on a pretend computer: axios 1.14.1 was downloaded and its helper ran on March 31, "
             "a file was left behind, and the steps to take are listed in order")
    loop = f'dur="{total}s" repeatCount="indefinite"'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" font-family="{FONT}" font-size="{SIZE}" style="white-space:pre" role="img" aria-label="{label}">
<rect width="{WIDTH}" height="{height}" rx="10" fill="#0d1117"/>
<rect x=".5" y=".5" width="{WIDTH - 1}" height="{height - 1}" rx="9.5" fill="none" stroke="#30363d"/>
<circle cx="20" cy="18" r="5.5" fill="#ff5f57"/><circle cx="38" cy="18" r="5.5" fill="#febc2e"/><circle cx="56" cy="18" r="5.5" fill="#28c840"/>
<text x="{WIDTH - 20}" y="22" text-anchor="end" fill="#6e7681" font-size="11.5">demo on a pretend computer</text>
<clipPath id="view"><rect y="{top}" width="{WIDTH}" height="{VISIBLE * LINE:.1f}"/></clipPath>
<clipPath id="typed"><rect x="{left}" y="{top}" width="{typed + 4:.1f}" height="{LINE}"><animate attributeName="width" {loop} calcMode="discrete" values="0;{typing};{typed + 4:.1f}" keyTimes="0;{times};1"/></rect></clipPath>
<clipPath id="shown"><rect width="{WIDTH}" height="{end:.1f}"><animate attributeName="height" {loop} values="0;0;{top + VISIBLE * LINE:.1f};{end:.1f};{end:.1f}" keyTimes="0;{t(3.4)};{t(4.6)};{t(5.2)};1"/></rect></clipPath>
<g clip-path="url(#view)"><g>
<animateTransform attributeName="transform" type="translate" {loop} calcMode="spline" values="0 0;0 0;0 -{half:.1f};0 -{half:.1f};0 -{full:.1f};0 -{full:.1f}" keyTimes="0;{t(10.5)};{t(12)};{t(16.5)};{t(18)};1" keySplines="0 0 1 1;.4 0 .2 1;0 0 1 1;.4 0 .2 1;0 0 1 1"/>
<text x="20" y="{first}" fill="#3fb950" font-weight="700">$</text>
<g clip-path="url(#typed)"><text x="{left}" y="{first}" textLength="{typed:.1f}" fill="#e6edf3">{escape(COMMAND)}</text></g>
<text x="{left}" y="{first + LINE}" fill="#8b949e" opacity="0">looking for projects (17 found)<animate attributeName="opacity" {loop} calcMode="discrete" values="0;1;0" keyTimes="0;{t(2.1)};{t(3.4)}"/></text>
<g clip-path="url(#shown)">{body}</g>
</g></g>
</svg>
'''


def main() -> int:
    path = os.path.join(HERE, "..", "assets", "demo.svg")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    answer = pretend_answer()
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(picture(answer))
    print(re.sub(r"\033\[[\d;]*m", "", answer))
    print(f"wrote assets/demo.svg, {os.path.getsize(path) // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())

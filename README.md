# amihacked

**Was this computer hacked through a package, an editor extension or an AI skill?**
One command tells you, even if the bad version is already gone.

```bash
npx --allow-git=root github:viehgroup/amihacked
```

<p align="center">
  <img src="assets/demo.svg" alt="amihacked finds that axios 1.14.1 was downloaded and ran on this computer in March, shows the file it left behind, and lists what to do in order" width="860">
</p>

Bad versions of popular packages are usually pulled within hours. By the time you read the news, your next
update has already replaced the bad one, and a normal scan says you're fine. But if it ran, it may already have your logins.

amihacked looks at three things:

- **What's here now:** packages in every project, editor extensions and AI skills.
- **What was here before:** what npm, pnpm, yarn, bun, pip, uv, cargo, gem, NuGet and Go remember downloading, npm's logs,
  editor logs, and the git history of your lockfiles.
- **What was left behind:** files that these attacks make, such as startup items, hidden scripts, and hooks in `.claude` and
  `.vscode`.

Then it tells you what to do, in an order that is safe. That matters: some of these attacks watch the login they
stole, and run a command [the moment you cancel it](https://isc.sans.edu/diary/Don%27t%20Revoke%20That%20Token%20Yet%3A%20Inside%20the%20keyv%20cacheable%20npm%20Worm/33218).

It only reads. Nothing about your computer is sent anywhere.

## Run it

You need Python 3.9 or newer, on Mac, Linux or Windows. Pick one:

```bash
npx --allow-git=root github:viehgroup/amihacked
uvx --from git+https://github.com/viehgroup/amihacked amihacked
pipx run --spec git+https://github.com/viehgroup/amihacked amihacked
git clone https://github.com/viehgroup/amihacked && cd amihacked && python3 -m amihacked   # Windows: python
```

`--allow-git=root` lets npm run a package straight from GitHub. Since version 12, npm refuses that without it.
The npm package called `am-i-hacked` is a different tool, made by someone else.

Add one of these at the end to ask something else:

```bash
./my-project           # only this project
--also /srv/www        # projects outside your home folder too
lookup axios@1.14.1    # is this version bad?
logins                 # which logins could a thief read here?
--json                 # for scripts
```

## Or ask your AI agent

```bash
npx skills add viehgroup/amihacked
```

In Claude Code: `/plugin marketplace add viehgroup/amihacked`, then `/plugin install amihacked@viehgroup`.

Then ask *"Am I hacked?"* or *"Was I affected by the axios attack?"* The skill runs the check, explains the answer,
and asks before it changes anything. It is [one text file](skills/am-i-hacked/SKILL.md) with no scripts in it.

## What the answer means

- **YES**: a bad version, or a file that only an attack makes, was on this computer. You see where, when, and how
  amihacked knows.
- **MAYBE**: a project asked for a bad version, but nothing shows that it was installed on *this* computer. Or a name
  matches something that could be harmless.
- **NO SIGNS**: nothing from a known attack was found. An attack nobody has reported yet can't be found this way.

If a part of the check could not finish, it says so and exits with code 2. It never calls that clean.

## Attacks it knows by name

For these it knows what they did, what they leave behind and how to clean up. On top of that it knows more than 100,000
bad packages and 2,700 removed editor extensions. The lists update themselves four times a day.

<!-- attacks: written by tools/update_data.py -->

| Date | Attack |
|---|---|
| 2026-12-22 | [pymilvus 3.0.6](https://safedep.io/blog/pymilvus-pypi-compromise) |
| 2026-12-21 | [Fake AI skills on skills.sh (LeaderboardCoup)](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| 2026-12-10 | [zotero-mcp-server 0.18.1](https://safedep.io/blog/zotero-mcp-server-pypi-compromise) |
| 2026-12-09 | [pyxcp 0.31.1 and 0.31.2](https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/) |
| 2026-11-16 | [WPPConnect WhatsApp server](https://github.com/wppconnect-team/wppconnect-server/issues/2734) |
| 2026-10-21 | [litellm 1.107.0](https://github.com/BerriAI/litellm/issues/47826) |
| 2026-10 | [Backdoored Claude Code extension in Cursor's store](https://phorion.io/blog/offical-claude-code-vsx-compromise/) |
| 2026-09-23 | [MemoryOS and the MemOS OpenClaw plugin](https://safedep.io/memtensor-sckit-worm-npm-pypi/) |
| 2026-08-20 | [arrayref, internment and append-only-vec (Rust)](https://safedep.io/arrayref-proc-macro1-rust-build-time-malware/) |
| 2026-08-04 | [keyv and cacheable worm (Shai-Hulud)](https://isc.sans.edu/diary/Don%27t%20Revoke%20That%20Token%20Yet%3A%20Inside%20the%20keyv%20cacheable%20npm%20Worm/33218) |

<details>
<summary>17 older attacks</summary>

| Date | Attack |
|---|---|
| 2026-07-18 | [Dendreo and git_credential_manager gems (SleeperGem)](https://aikido.dev/blog/sleepergem-rubygems-supply-chain-attack) |
| 2026-06-17 | [Mastra AI framework (easy-day-js)](https://www.mend.io/blog/mastra-npm-scope-takeover-easy-day-js/) |
| 2026-06-01 | [Shai-Hulud wave in Python and npm (Miasma)](https://socket.dev/blog/shai-hulud-descends-to-hades-miasma-pypi-wave) |
| 2026-05-18 | [Nx Console extension and AntV packages (kitty-monitor)](https://www.stepsecurity.io/blog/nx-console-vs-code-extension-compromised) |
| 2026-05-11 | [TanStack and Mistral packages (Mini Shai-Hulud)](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
| 2026-04-30 | [PyTorch Lightning 2.6.2 and 2.6.3](https://socket.dev/blog/lightning-pypi-package-compromised) |
| 2026-04-24 | [elementary-data 0.23.3](https://github.com/elementary-data/elementary/issues/2205) |
| 2026-03-31 | [axios 1.14.1 and 0.30.4](https://unit42.paloaltonetworks.com/axios-supply-chain-attack/) |
| 2026-03-27 | [telnyx 4.87.1 and 4.87.2](https://socket.dev/blog/telnyx-python-sdk-compromised) |
| 2026-03-24 | [litellm 1.82.7 and 1.82.8](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/) |
| 2026-03-23 | [Checkmarx extensions on Open VSX](https://checkmarx.com/blog/checkmarx-security-update/) |
| 2026-03-20 | [CanisterWorm](https://socket.dev/blog/canisterworm-npm-publisher-compromise-deploys-backdoor-across-29-packages) |
| 2025-11-24 | [Shai-Hulud 2.0](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack) |
| 2025-09-15 | [Shai-Hulud, the first npm worm](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/) |
| 2025-09-08 | [chalk, debug and others](https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised) |
| 2025-08-26 | [Nx (s1ngularity)](https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c) |
| 2025-07-18 | [eslint-config-prettier and friends](https://www.bleepingcomputer.com/news/security/popular-npm-linter-packages-hijacked-via-phishing-to-drop-malware/) |

</details>

<!-- /attacks -->

Is one missing? [Add it with one small file](CONTRIBUTING.md).

## How it was tested

- **Real package managers, on Windows, Mac and Linux.** npm, pnpm, yarn, bun, pip, uv and cargo installed a harmless old
  version, then updated it, and the project was deleted. amihacked still found the old version every time.
  [`tests/live.py`](tests/live.py) runs this on every change.
- **False alarms.** The lockfiles of 20 big open-source projects (VS Code, Next.js, Kubernetes, Kibana and others, 33,064
  packages) and 3,634 installed popular packages: 0 false alarms.
- **Real history.** In the git history of 7 open-source projects, about 60,000 package versions, it found one that had
  asked for a hacked version for three days this June. We confirmed it by hand.
- **Hostile projects.** Names that try to draw on your terminal, git settings that try to start a program, archives
  built to blow up. All are in the [test suite](tests/test_computer.py).

## Safe to run on a computer you don't trust

- It reads files and never runs what it finds. When it asks git for history, every setting that could start a program is
  switched off.
- `npx` starts it without Python's startup files, because some of these attacks hide in them.
- For logins it only checks that a file exists. For a few shared files, such as `.npmrc`, it also checks for a word like
  `_authToken`. It never shows or keeps what's inside.
- The only thing it downloads is the lists, from this repo. `--offline` stops that too.

## What it can't do

- Find an attack that nobody has reported. The big public list can also be slow: one attack in December was added 13 days
  late, with one of its two bad versions missing. That's why the attacks above have their own files here.
- See what a deleted cache would have shown. If you never use git and you cleared your caches, the past is gone.
  Uninstalling a Ruby gem also deletes its download.
- Look inside Docker images, other people's accounts on the computer, or your build servers. Run it there too, or use the
  GitHub Action below.
- Prove that a computer is clean. If it was hit and it matters, reinstall it.

We leave out about 140,000 packages that were only spam to earn tokens, because they didn't hack anyone, and old
`fsevents` 1.x, which would raise a false alarm in many old projects.

## In GitHub Actions

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0   # so the history can be checked too
- uses: viehgroup/amihacked@main
```

## Other tools worth knowing

[Bumblebee](https://github.com/perplexityai/bumblebee) by Perplexity checks many developer computers against a list you
give it, on Mac and Linux. [Dev Machine Guard](https://github.com/step-security/dev-machine-guard) by StepSecurity lists
what is installed on a developer's computer. [shai-hulud-detect](https://github.com/Cobenian/shai-hulud-detect) checks a
project for that family of worms.

## Credits

Lists: [OpenSSF malicious packages](https://github.com/ossf/malicious-packages) (Apache-2.0) and
[Microsoft's removed extensions](https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md). Attack details
come from the researchers linked in each file under [`attacks/`](attacks).

Made by the VIEH Security Team at [VIEH Group](https://github.com/viehgroup). MIT license.

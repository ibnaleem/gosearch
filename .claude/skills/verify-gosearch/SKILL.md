---
name: verify-gosearch
description: Build and drive the real gosearch CLI (username OSINT scanner) and capture proof of its behavior. Use after changing main.go, run.go, internal/ or data.json, or when asked to verify, run or demo a gosearch scan, flag, site entry or output file.
---

# Verify gosearch

gosearch is a short-lived Go CLI. There is no server: build once, then each drive is one process that exits.

Drive it only through `scripts/verify.py` (Python 3 stdlib). Two facts make a bare `./gosearch -u name` misleading:

- It downloads `data.json` from GitHub `main` on every scan. Local edits to `data.json` are ignored unless that download fails.
- Every scan sends the username to about 300 sites, 60 candidate domains and several breach APIs.

The helper runs the binary behind a private proxy that reaches only the hosts you allow, so by default the local `data.json` is used and nothing leaves the machine. Run every command from the repo root.

## Launch

```sh
python3 .claude/skills/verify-gosearch/scripts/verify.py build
```

Ready when it prints `built .../tmp/verify-gosearch/bin/gosearch`. Needs the Go version in `go.mod`; the first build may download modules. Rebuild after every Go change.

## Doctor

```sh
python3 .claude/skills/verify-gosearch/scripts/verify.py doctor
```

Read-only. `OK ... is current and runs` means the binary exists, is newer than all Go sources, and `-h` works. `FAIL` names the fix. Run it before driving and whenever a result looks wrong.

## Drive

```sh
python3 .claude/skills/verify-gosearch/scripts/verify.py run --label site-found --allow github.com -- -u octocat -nfp
```

Everything after `--` goes to gosearch unchanged.

| Option | Use |
| --- | --- |
| `--label NAME` | Required. Names the evidence folder; use the feature ID. |
| `--allow HOST` | Exact host the scan may reach. Repeatable. None means offline. |
| `--allow-all` | Real, unrestricted scan. Only with the user's agreement and a username they chose. |
| `--data FILE` | Site list to use instead of the repo's `data.json`. |
| `--keep-env VAR` | Pass one variable through, such as `LEAKCHECK_API_KEY`. No others are inherited. |

- Allow `raw.githubusercontent.com` only to prove the download path. It replaces the local list.
- Each run has its own working directory and proxy port, so runs can go side by side.
- The working directory is a scratch folder: give `-f` an absolute path, and leave `-o` relative so its files are collected.
- Use `octocat` (GitHub's mascot account) as the known name and `gosearch-no-such-user-7f3a` as the missing one. Don't scan real people.
- gosearch exits 1 when any scan fails or times out. The helper itself exits 0 and prints `exit=<code>`: read that line.

Pick the recipe from [features/README.md](features/README.md).

## Evidence

Each run prints `evidence=<dir>`, a new folder under `tmp/verify-gosearch/evidence/` (gitignored):

| File | Content |
| --- | --- |
| `command.txt` | gosearch arguments, Breach Directory key redacted |
| `stdout.txt`, `stderr.txt`, `exit.txt` | Raw output with ANSI codes, and exit code |
| `proxy.log` | Every host requested, `ALLOW` or `DENY` |
| `cwd/` | The site list used and every file gosearch wrote |

Proof standards:

- Drive the built binary with real flags. `go test` results are not proof of the user path.
- Show the action and the result: `command.txt` plus the matching `stdout.txt` lines and `exit.txt`.
- Check the side effect too: the result file in `cwd/` must agree with stdout.
- For a detection claim, show both a known and a missing username, and an `ALLOW` line for the site. "Not found" without `ALLOW` means the site was never asked.
- The proxy is the only stand-in. It blocks hosts; it never fakes a response.
- Breach module output can hold leaked data. Never paste it into a PR, and redact usernames there.

## Cleanup

```sh
python3 .claude/skills/verify-gosearch/scripts/verify.py cleanup
```

Removes the binary and scratch directories and keeps `tmp/verify-gosearch/evidence/`. Run it when no other `run` is active. No process outlives a run, so there is nothing to kill.

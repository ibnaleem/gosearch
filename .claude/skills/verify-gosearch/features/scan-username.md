# Scan one username

A user gives one username and gets a report from each source, a results table, a scan status, and a text file with the findings.

## Sub-features

- `scan-found` reports a hit and exits 0.
- `scan-file` saves the hits to `<username>_<date>_<time>.txt`.
- `scan-failed` reports `failed` and exits 1 when no source could be searched.
- `scan-timeout` stops at the limit, reports `timed-out` and exits 1.

## How to get to it (user POV)

- Run `gosearch -u <username>` or `gosearch --username <username>`.
- Add `-t <duration>` or `--timeout <duration>`.
- Add `-o <dir>` or `--output <dir>` to choose where the file goes.

## Driving it with verify.py

Preconditions: baseline only. `scan-found` needs network access to `github.com`.

- **Hit and file.** Run `verify.py run --label scan-found --allow github.com -- -u octocat -nfp`. Prints `exit=0`. stdout has `Found 1 sites with the query octocat`, `https://github.com/octocat` and `completed: 1, failed: 0, timed-out: 0`. `cwd/octocat_*.txt` lists the same URL.
- **Long flags.** Run `verify.py run --label scan-long --allow github.com -- --username octocat --no-false-positives --output results`. Same result, with the file in `cwd/results/` and `Saved to` showing `results`.
- **Nothing reachable.** Run `verify.py run --label scan-failed -- -u octocat -nfp`. Prints `exit=1`. stdout has `no site could be checked` and `completed: 0, failed: 1, timed-out: 0`. `cwd/` holds only `data.json`.
- **Timeout.** Run `verify.py run --label scan-timeout -- -u octocat -t 1ms`. Prints `exit=1`. stdout has `completed: 0, failed: 0, timed-out: 1`.

## Gotchas

- A scan is `completed` if at least one source succeeded. Red `[x]` lines from other sources are expected and don't change the exit code.
- An empty result file is normal when a search finished with no hits, and after a timeout. Only a failed scan leaves no file.
- `N site(s) could not be checked` is expected: it counts the hosts the proxy denied.

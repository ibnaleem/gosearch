# Scan one username

A user gives one username and gets a report from each source, a results table, a scan status, and a text file with the findings.

## Sub-features

- `scan-found` reports a hit and exits 0.
- `scan-file` saves the hits to `<username>_<date>_<time>.txt`.
- `scan-escape` shows control characters in results as text such as `\x1b`, on screen and in the file.
- `scan-failed` reports `failed` and exits 1 when no source could be searched.
- `scan-timeout` stops at the limit, reports `timed-out` and exits 1.

## How to get to it (user POV)

- Run `gosearch -u <username>` or `gosearch --username <username>`.
- Add `-t <duration>` or `--timeout <duration>`.
- Add `-o <dir>` or `--output <dir>` to choose where the file goes.

## Driving it with verify.py

Preconditions: baseline only. `scan-found` needs network access to `github.com`.

- **Hit and file.** Run `verify.py run --label scan-found --allow github.com -- -u octocat -nfp`. Prints `exit=0`. stdout has `Found 1 sites with the query octocat`, `https://github.com/octocat` and `completed: 1, failed: 0, timed-out: 0`. `cwd/octocat_*.txt` lists the same URL.
- **Long flags.** Run `verify.py run --label scan-long --allow github.com -- --username octocat --no-false-positives --output results`. Same result, with the file in `cwd/results/` and `Output directory` showing `results`.
- **Control characters.** Make a list whose one entry matches any name, then scan a name holding a color code:

  ```sh
  printf '{"websites":[{"name":"Any","base_url":"https://github.com/octocat?q={}","errorType":"status_code"}]}' > "$TMP/any.json"
  esc=$(printf '\033')
  verify.py run --label scan-escape --data "$TMP/any.json" --allow github.com -- -u "octo${esc}[31mcat" -nfp
  ```

  Prints `exit=0`. stdout and `cwd/octo*.txt` both have `Found 1 sites with the query octo\x1b[31mcat`, with `\x1b` as four plain characters. The file has no raw escape byte.
- **Nothing reachable.** Run `verify.py run --label scan-failed -- -u octocat -nfp`. Prints `exit=1`. stdout has `no site could be checked` and `completed: 0, failed: 1, timed-out: 0`. `cwd/` holds only `data.json`.
- **Timeout.** Run `verify.py run --label scan-timeout -- -u octocat -t 1ms`. Prints `exit=1`. stdout has `completed: 0, failed: 0, timed-out: 1`.

## Gotchas

- A scan is `completed` if at least one source succeeded. Red `[x]` lines from other sources are expected and don't change the exit code.
- An empty result file is normal when a search finished with no hits. A failed, timed-out or interrupted search with nothing to save leaves no file.
- `N site(s) could not be checked` is expected: it counts the hosts the proxy denied.

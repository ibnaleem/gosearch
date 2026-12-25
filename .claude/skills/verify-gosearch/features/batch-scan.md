# Scan a list of usernames

A user points gosearch at a text file and gets one report and one result file per username, plus combined totals.

## Sub-features

- `batch-parse` skips blank lines, `#` comments and duplicates, and trims spaces.
- `batch-jobs` scans several usernames at once without mixing their reports.
- `batch-files` writes one file per username.

## How to get to it (user POV)

- Run `gosearch -f <file>` or `gosearch --file <file>`.
- Add `-j <n>` or `--jobs <n>` (default 1).

## Driving it with verify.py

Preconditions: network access to `github.com`, and a list file:

```sh
printf '# comment\noctocat\n\noctocat\n  gosearch-no-such-user-7f3a  \n' > "$TMP/users.list"
```

- **Parallel batch.** Run `verify.py run --label batch-jobs --allow github.com -- -f "$TMP/users.list" -j 2 -o results -nfp`. Prints `exit=0`. stdout has exactly two `:: Scan <name>` lines and `completed: 2, failed: 0, timed-out: 0`. Each name's report is one unbroken block.
- **Files.** `cwd/results/` holds one file per name. The `octocat` file lists `https://github.com/octocat`; the other is empty.
- **One at a time.** Run the same command with `--label batch-serial` and without `-j 2`. Same totals, with `octocat` reported first.

## Gotchas

- `-f` needs an absolute path, because the scan runs in a scratch directory.
- With `-j` above 1, reports appear in finishing order, not file order.
- One failed or timed-out username makes the whole run exit 1.

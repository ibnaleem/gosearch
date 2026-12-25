# Help and argument errors

gosearch explains its flags on request and rejects bad input before scanning anything.

## Sub-features

- `cli-help` prints usage and exits 0.
- `cli-reject` prints one `error:` line on stderr and exits 1.

## How to get to it (user POV)

- Run `gosearch -h` or `gosearch --help`.
- Run gosearch with missing, conflicting or invalid flags.

## Driving it with verify.py

Preconditions: baseline only. No network.

- **Help.** Run `verify.py run --label cli-help -- -h`. Prints `exit=0`. stdout starts with `Usage: gosearch (-u <username> | -f <file>) [options]`.
- **Rejected input.** Run `verify.py run --label cli-reject -- <args>` for each row. Every one prints `exit=1`, has empty stdout and an empty `proxy.log`, and shows this on stderr:

| `<args>` | stderr contains |
| --- | --- |
| `-u a -f b` | `exactly one of -u/--username or -f/--file is required` |
| `-u ' '` | `the username or file must not be blank` |
| `-u a -j 0` | `-j/--jobs must be positive` |
| `-u a -t=-1s` | `-t/--timeout must not be negative` |
| `-u a extra` | `unexpected positional arguments: extra` |
| `--bogus` | `flag provided but not defined: -bogus` |
| `-f /nope` | `open username file "/nope"` |

## Gotchas

- Running with no arguments gives the same error as the first row.
- A file with only comments or blank lines is also rejected, with `contains no usernames`.
- File errors don't include the `For help: gosearch -h` line; flag errors do.

# gosearch verification map

The maintained source for verifying what gosearch users see. Read this index, then follow the matching feature file.

## Baseline preconditions

- Run from the repo root. `verify.py` below means `python3 .claude/skills/verify-gosearch/scripts/verify.py`.
- `verify.py build` has run and `verify.py doctor` prints `OK`.
- No seed data is needed. Files named in a recipe go in a temporary directory, shown as `$TMP`.

## Driving conventions

- Treat commands as literal, apart from `$TMP`.
- Match output by its text, not by line number: `:: Scan <name>`, `:: Scan Summary ::`, `:: Search`, `[x]`, `[!]`, `[-]`, `[+]`.
- stdout contains ANSI color codes even when captured, so don't anchor a match at the start of a colored line.

## Proof and skip reporting

- Cite the evidence folder for every claim, with the feature ID as its label.
- Report a path you could not reach with the command tried and the unmet precondition, such as a missing API key.
- Don't report a skipped entry point as verified through another one.

## Feature entry contract

Each file has an H1, one paragraph, then four H2s in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with verify.py`, `Gotchas`.

## Features

- [Scan one username](./scan-username.md): `-u`, result files, exit code, timeout.
- [Scan a list of usernames](./batch-scan.md): `-f`, `-j`, `-o`.
- [Site detection](./site-detection.md): `data.json` entries, local and downloaded list, `-nfp`.
- [Profile and breach modules](./modules.md): Gravatar, GitHub, Keybase, breach sources, API keys.
- [Help and argument errors](./cli-errors.md): `-h` and rejected input.

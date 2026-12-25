# Profile and breach modules

Before the site search, each scan asks dedicated sources for profile details or leaked credentials. Every source prints its own block and, on success, a line under `:: RESULTS ::`.

## Sub-features

- `module-profile` shows profile details from Gravatar, Keybase and GitHub.
- `module-breach` shows leaks from HudsonRock, VantaPrism, ProxyNova and LeakCheck, with no key needed.
- `module-keyed` adds Breach Directory, LeakCheck Pro, HaveIBeenRansom and Breach House when a key is given.
- `module-skipped` says which source was skipped for lack of a key.

## How to get to it (user POV)

- Run any scan. Profile sources and the keyless breach sources always run.
- Add `-bd <key>` or `--breach-directory <key>` for Breach Directory.
- Set `LEAKCHECK_API_KEY`, `DARKEYE_HIBR_API_KEY` or `DARKEYE_BREACHHOUSE_API_KEY` in the environment or a `.env` file.

## Driving it with verify.py

Preconditions: network access to the hosts named. Keyed sources need the user's own key; without one, report them as not verified.

- **Profiles.** Run `verify.py run --label module-profile --allow gravatar.com --allow keybase.io --allow api.github.com -- -u octocat -nfp`. Prints `exit=0`. `:: RESULTS ::` has a `Github` line with `1 profile found`, and `cwd/octocat_*.txt` has `GitHub username found: octocat`.
- **Skipped sources.** The same stdout has `Skipping Breach Directory: no API key provided`, `defaulting to the free LeakCheck public API` and `DARKEYE_HIBR_API_KEY not set`.
- **Keyless breach source.** Allow one host: `cavalier.hudsonrock.com`, `api.vantaprism.io`, `api.proxynova.com` or `leakcheck.io`. Run `verify.py run --label module-breach --allow <host> -- -u gosearch-no-such-user-7f3a -nfp`. That source's block has no `[x]` line, and `proxy.log` has an `ALLOW` line for the host.
- **Keyed source.** Run `verify.py run --label module-keyed --keep-env LEAKCHECK_API_KEY --allow leakcheck.io -- -u gosearch-no-such-user-7f3a -nfp`. The `defaulting to the free LeakCheck public API` line is gone. Other hosts are `haveibeenransom.com`, `breach.house` and, for `-bd`, `breachdirectory.p.rapidapi.com`. Allow `weakpass.com` as well to see cracked hashes.

## Gotchas

- GitHub allows 60 keyless requests an hour and one `octocat` scan can use them all. The report then ends `failed: mutual followers, commit emails`; the profile line still proves the module. If the user has `GITHUB_TOKEN` set, `--keep-env GITHUB_TOKEN` raises the limit.
- `[x] ... Forbidden` means the proxy denied the host. A source that refused the request itself says `HTTP 403` or another status.
- `VantaPrism rate limit reached, skipping` has no `[x]` but means nothing was looked up. Run it again later.
- Allowing `keybase.io` also lets the site search check it, so one site hit there is expected.
- LeakCheck and the DarkEye sources also look up common email addresses made from the username. Keep to the missing username.
- Keyed lookups may cost the user credits. Ask first.

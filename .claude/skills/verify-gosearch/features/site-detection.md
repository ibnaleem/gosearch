# Site detection

For each entry in the site list, gosearch reports whether the username has a profile there. Entries it can't decide are listed as unverified. This is the recipe for any `data.json` change.

## Sub-features

- `site-entry` detects an existing and a missing username for one entry.
- `site-local` uses the local `data.json` when the download fails.
- `site-remote` uses the list downloaded from GitHub `main`.
- `site-unverified` lists undecidable sites, and `-nfp` hides them.

## How to get to it (user POV)

- Run any scan. The site report is the last block before `:: RESULTS ::`.
- Add `-nfp` or `--no-false-positives` to hide unverified sites.

## Driving it with verify.py

Preconditions: network access to the site under test. To test one entry, copy it from `data.json` into its own list, for example:

```sh
printf '{"websites":[{"name":"Codeberg","base_url":"https://codeberg.org/{}","follow_redirects":true,"errorType":"status_code"}]}' > "$TMP/one.json"
```

- **Existing name.** Run `verify.py run --label site-entry-found --data "$TMP/one.json" --allow codeberg.org -- -u forgejo`. stdout has `using local copy instead`, `Searching 1 site(s) for forgejo` and `Found 1 sites`.
- **Missing name.** Run `verify.py run --label site-entry-missing --data "$TMP/one.json" --allow codeberg.org -- -u gosearch-no-such-user-7f3a`. stdout has `No sites found`, no `could not be checked` line, and `proxy.log` has `ALLOW CONNECT codeberg.org:443`.
- **Full local list.** Run `verify.py run --label site-local --allow github.com -- -u octocat`. The number in `Searching <n> site(s)` equals `grep -c '"base_url"' data.json`. stdout also lists `unverified sites`.
- **Hide unverified.** Repeat with `--label site-nfp` and a final `-nfp`. The unverified list is gone and `No False Positives : true` appears near the top.
- **Downloaded list.** Run `verify.py run --label site-remote --data "$TMP/one.json" --allow raw.githubusercontent.com --allow github.com -- -u octocat -nfp`. No `using local copy` line, and `Searching <n> site(s)` shows the full published list instead of 1.

## Gotchas

- Without the `using local copy instead` line, the run did not test your local `data.json`.
- Also allow the host in `url_probe`, and any host the site redirects to. If `could not be checked` appears in a one-entry run, look for the missing host in `proxy.log`.
- The proxy denies plain `http://` sites. Those entries can only be checked with an `https://` address.
- A known username per site is your choice: pick a project or brand account, not a private person.
- A site can block automated requests from one network and not another. Repeat before calling an entry broken.

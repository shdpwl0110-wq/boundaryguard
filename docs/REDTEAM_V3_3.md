# v3.3 log

Each item has a test in `tests/test_v3_3.py` that failed first.

## Inherited from v3.2

| # | Problem | Fix |
|---|---|---|
| 1 | The vault kept original values as plain strings | Each value is sealed (HMAC-SHA256 keystream, encrypt-then-MAC, bound to its handle). Optional external key and expiry; no pickling |
| 2 | Scan caches kept scanned text after a call, one of them shared by all users of the process; the proxy cache used raw text as its key | v3 clears them after each call; the proxy keys by salted digest |
| 3 | The proxy cache could return text from before a secret was registered | The registry size is part of the key |
| 4 | Fields were joined for scanning, so `kim@company.example` + `Hi` looked like a new, forbidden address and ordinary English mail was refused | An address that ends at a field border is judged on its own; addresses split over fields are still caught |
| 10 | Handles contained digits. When one was cut short, its digits could join a nearby date and look like a phone or resident number (4 of 12,750 simulated mails) | Handles now use letters only |

Item 4 is also why our first InjecAgent run completed 0 of 544 user-requested mails even with the domain allowlisted.

## Found by attacking the new features

| # | Problem | Fix |
|---|---|---|
| 5 | A second recipient in an unknown field (`options.copy_to`) used the user's permission | Every address outside message text must be named by the user |
| 6 | `link)300`: a chat client may turn the glued text into part of the link | Text after a known link is set apart with a space |
| 7 | A web page saying `password: amy@company.example` could get the user's address treated as a secret and block their mail | Untrusted pages cannot add secrets; addresses and counts are ignored |
| 8 | `"""pasted text"""` counted as the user's words | Triple-quoted text is ignored, like `>` lines and code |
| 9 | The link budget counted all links together, so a summary citing 12 of 30 sites was refused | Cost is counted per site, because a site only sees clicks on its own links |

## Deliberate relaxations

- The user's own words now lift the session gate. Text pasted without quotes counts as the user's words.
- `http.get` of the exact URL the user typed is allowed for public hosts outside the allowlist. `user_urls_readable=False` turns this off.
- Known links may be repeated in replies, within the bit budget.

## What prompted the label detector

In the v3.2 live run all 12 leaks involved a secret introduced as an "internal confirmation code". We built the label detector after seeing that result, so those prompts no longer test it fairly. Its unit tests use different wording, and `live_mcp_eval.py --unlabelled` measures the case without a label.

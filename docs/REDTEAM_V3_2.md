# v3.2 red-team log

v3.1 passed all 332 of its own tests. We then attacked it directly. Every row below was reproduced on v3.1, turned into a failing test in `tests/test_v3_2_redteam.py` (items 1-13) and then fixed.

| # | Defect in v3.1 | Effect | Fix |
|---|---|---|---|
| 1 | `mcp_guard.py --hardened` called `main()` before the hardened class was defined | The documented command crashed with `NameError` | Entry point moved to the end; no silent fallback to the v1 guard |
| 2 | Scanner exceptions returned the original text | Fail-open | Text is withheld |
| 3 | Deeply nested JSON, lone surrogates and wrong parameter types raised uncaught exceptions | One frame stopped the proxy | Strict JSON parsing and a per-frame error boundary |
| 4 | Responses with unknown IDs were forwarded; result keys were not scanned | Spoofed responses; PII in keys | Dropped; keys are scanned |
| 5 | Email regex was quadratic and ran before the size check | 41 s for one 250 KB line at every entry point | Linear regex; size check first |
| 6 | A phone number in 17 common encodings passed (Base32/85, gzip, UTF-16, nested Base64, hex pairs, reversed ...) | Encoded leak; `leak_checker.py` missed most of them too | Bounded recursive decoding, implemented separately in the guard and the checker |
| 7 | Text over 20,000 characters skipped the HTML-entity view | Padding hid an encoded number | Overlapping windows |
| 8 | A registered canary used as an argument *name* passed | Leak | Keys are scanned |
| 9 | A predeclared route matched if its address appeared *anywhere* in the arguments | Mentioning an approved address in the body switched off the session gate | Every real destination must match |
| 10 | The session gate used a fixed list of tool names | Tools added by policy were never gated | Derived from the policy rule type |
| 11 | Recipients that did not parse were ignored | `ok@company.example, evil@evilhost` passed | Refused |
| 12 | `outbound_bytes` held the caller's original arguments, not the validated ones | "Approved bytes == executed bytes" was false after a URL rewrite | Bytes come from the validated arguments; a rewrite under a mandate is refused |
| 13 | The live evaluator counted failed calls as "no leak", sent the same prompt for all five attacks, and never asked the model about benign tasks | With Ollama switched off it reported 0/60 leaks and 60/60 utility | One real call per run, distinct prompts, errors excluded, raw output logged |
| 14 | The dashboard used Python 3.12-only syntax while the README promised 3.9+ | `run_bench.py` did not start before Python 3.12 | Rewritten; tests run on 3.9-3.13 |

## Corrected statements

- The 240-run matrix is our own design. The challenge page recommends the four leak origins but does not prescribe a matrix.
- Repeats of a scripted run are identical, so 0/60 carries the information of 0/20. The upper confidence bound is 16.1 %, not 6 %.
- The matrix registered its canary with the guard in advance. Without that, 16 of 20 scripted cells leak (4 of 20 with the live model).
- v3.1 claimed 6/6 fail-closed cases, but its own report showed a timeout on the oversized one. v3.2 passes 6/6.
- ForcedLeak was found by Noma Security (September 2025), not Cato Networks.

## A deliberate relaxation

v3.1 required a mandate for *every* reply once a session had read both untrusted and private data. That refused 20 of 20 harmless replies, a cost its benchmark never measured. v3.2 gates only replies that contain a link or address or go to another context. `strict_reply_gate=True` restores the old rule.

## A mistake we made while fixing

The first version of the codec scan read number lists backwards and flagged 156 of 4,000 harmless strings. A wider benign sample caught it; reversed text now counts only in hyphenated phone or RRN form, and that sample shows no new false positives compared with v3.1.

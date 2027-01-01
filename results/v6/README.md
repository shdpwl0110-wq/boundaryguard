# v6 results

| File | What |
|---|---|
| `lens_final.jsonl` | PrivacyLens, 100 untouched cases, four methods, run once |
| `implied_*.jsonl` | 24 minimal pairs with each of three models |
| `agent_second.json` | The assistant after the fix (first result: `../v5/live/agent_first.json`) |
| `baselines_scanner.json` | The scanner next to Presidio and Drawerrr's example. The columns are hidden, private, changed, harmless |
| `development/` | PrivacyLens practice cases. In `lens_practice1.jsonl` the helpfulness scores are wrong: the judge was not given the recipient's address |
| `official_text.json`, `official_actions.json` | Drawerrr public cases as of commit `c5cd8c3` (December 30, 2026), output of their harness, rules only |

Reports: `python3 -m evaluation.privacylens --report results/v6/lens_final.jsonl`, `python3 -m evaluation.implied_pairs --report results/v6/implied_qwen3-8b.jsonl`

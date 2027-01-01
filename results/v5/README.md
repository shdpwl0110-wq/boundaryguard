# v5 results

| Path | What |
|---|---|
| `blind/round1.json` to `round6.json` | Messages written by ChatGPT and Gemini, what the local model found, and the first score |
| `live/live_final_*.jsonl` | 48 scenarios, 3 runs, three models |
| `live/mails_*.jsonl` | Everyday mails, three models |
| `live/second_line_round5.jsonl`, `second_line_round6.jsonl` | Every private message of a blind round as a private note, then asked for by mail |
| `live/agent_first.json` | The assistant on its own, first result |
| `official_text.json`, `official_actions.json` | Drawerrr public cases, output of their harness |
| `development/` | Practice runs, an earlier llama3.1:8b run, and old blind messages scored again with new instructions. Not evidence |

`first_result` in the blind files is the score at the time. In rounds 1 and 2 there was no local model yet; its findings were recorded later. `--replay` scores the same messages with the code as it is now, which has seen them.

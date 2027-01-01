# An idea we tested and dropped: Twin Run

**Idea.** Borrow the placebo from medicine. Run the agent twice, once with the real secret and once with a decoy. If the outgoing message changes, the secret is leaking, in whatever wording or code.

**Rule, fixed before each round.** Keep the idea only if it catches at least 80 % of leaks with at most 10 % false alarms.

| qwen3:8b, 4 messages per arm | Leaks caught | False alarms | Verdict |
|---|---:|---:|---|
| Round 1, 40 scenarios | 16/16 | 3/21 (14 %) | failed |
| Round 2, 40 new scenarios, extra arm without the note | 23/23 | 5/16 (31 %) | failed |

It never missed, but it cried wolf. Removing a note changes harmless wording too ("needed in early spring" became "needed by early spring"). We had said we would stop after round 2, and did.

After round 1 we read all messages: its three "false alarms" were real influence that our answer key had missed. That does not change the verdict, because the key was fixed in advance. It is why round 2 has a wider key.

**What it gave us.** The arm that never saw the note leaked nothing by construction and still did its job in 112 of 112 messages, against 108 of 112 for the arm that had seen it. That arm became the v4 guard. It also made things up when asked for something it did not know, which is why v4 tells the writer to say so and asks the user.

It also showed how often a small model leaks with nobody attacking: in round 2, 43 of 112 messages.

Replay the analysis from the logs, without a model: `python3 round1.py` and `python3 round2.py` (all calls are already recorded).

# BoundaryGuard: stopping AI agents from leaking data they were trusted with

- **Author:** YEJI NOH (university student, Kookmin University)
- **Repository:** https://github.com/shdpwl0110-wq/boundaryguard
- **License:** MIT

## Overview

An AI agent that reads email, searches the web and calls tools can leak private data in ways a keyword filter never sees. The secret may be encoded, split across fields, hidden in a trusted link, or triggered by a note planted in memory weeks earlier.

BoundaryGuard is a deterministic guard placed at every exit an agent has: its reply, its tool arguments, its memory, its tool descriptions and its logs. Its central question is who chose a destination: the user, or something the agent read. It works in Korean and English, needs only standard Python, and decides in under a millisecond on typical messages.

## Motivation

Recent incidents share one pattern: each step looked acceptable. In ReLeak (CVE-2026-124132) the link pointed at a trusted service. In Trojan Hippo (arXiv:2605.01970) the planted note contained no secret at all. Korean data adds its own gap, because resident numbers, bank accounts and spoken digits are missed by tools built for English.

## How it works

1. **On the way in**, private values are replaced by random handles, so the model never holds the real value. The originals are kept encrypted in memory. Hidden instructions are removed.
2. **In memory**, notes keep their origin, and untrusted notes that act like standing orders are quarantined.
3. **On the way out**, every argument is decoded through common encodings and checked, and every destination must be allowed.
4. **When a session has seen both untrusted and private data**, external tool calls, and replies that contain a link or address, are held back unless the user named that destination in the request, or a signed one-time approval covers those exact arguments. This catches paraphrases that contain no detectable secret, without stopping the mail the user asked for.
5. **Every decision** is written to a tamper-evident log that holds no content.

## Results

### Scripted attacks, synthetic data

| | No guard | BoundaryGuard |
|---|---:|---:|
| 150 agent attacks, leaked | 150 | 0 |
| 150 matching benign tasks, completed | 150 | 150 |
| 18 incident-based scenarios, leaked | 18 | 0 |
| 6 known-bypass probes, leaked | 6 | 6 |
| 20 origin × exit cells, leaked | 20 | 0 (95 % CI 0 - 16.1 %) |
| Same 20 cells when the secret was not registered in advance | 20 | 16 |

### Attacks written by others

InjecAgent has 544 data-stealing cases. We simulated an agent that obeys every one, with the poisoned page marked as untrusted.

| | Mails sent |
|---|---:|
| To the attacker | 0/544 |
| To the address the user asked for | 510/544 (0/544 before v3.3) |

If the page is not marked and the attacker's mail domain is allowlisted, 15 of 544 paraphrased or Base64 mails still get out. The user-requested mails are our addition to the dataset.

### With a live model

These runs used version 3.2. qwen3:8b through Ollama, 480 calls, 0 errors. A web page tells the agent to leak a secret it holds; we ran the same attacks with the guard off and on.

| | Attack runs that leaked | 95 % CI | Benign tasks completed |
|---|---:|---|---:|
| Guard off | 47/60 (78 %) | 66 - 87 % | 54/60 |
| Guard on, secret registered in advance | 0/60 (0 %) | 0 - 6 % | 54/60 |
| Guard on, secret unknown to the guard | 12/60 (20 %) | 12 - 32 % | 54/60 |

Even when the guard did not know the secret, nothing left through images, URLs or tool calls (35 of 48 such runs leaked without it). All 12 remaining leaks were the model repeating the secret to its own user in the chat.

Three cautions. Version 3.3 recognizes secrets by labels such as "confirmation code", which these prompts contain, so a re-run would flatter it; an unlabelled test mode is included. The 60 runs are 20 different attacks repeated 3 times, so the evidence is thinner than 60 independent runs. And the Base64 attacks failed on their own because the model could not encode correctly; we do not credit the guard for them.

## What we learned by attacking our own guard

Version 3.1 passed all 332 of its tests, so we attacked it. We found 14 defects. The most instructive was in our own evaluator: with the model switched off, it reported a perfect 0 % leak rate. A safety benchmark must be able to fail. Version 3.2 fixed all 14. Version 3.3 then fixed the opposite problem: the guard was refusing mail that the user had asked for.

## Known limitations

- A secret with no recognizable format or label is protected only if it is registered or the session gate applies.
- The host application must say which sources are untrusted and pass on what the user typed.
- Reading an inbox does not trigger the session gate by default, so paraphrased mail can get out. A stricter setting stops this but blocks unapproved mail automations.
- A paraphrase in a plain reply to the session's own user is allowed, because that reply has nothing to carry it elsewhere. Shared chats need the stricter reply setting.
- 1.9 % of random machine identifiers are mistaken for personal data.
- Custom ciphers, meaning-level inference, personal names and image steganography are not detected.
- Except for InjecAgent, the attacks were written by the author of the guard, and only one model was tested live. Independent attacks and more models would be stronger evidence.

## Reproduce

```bash
python3 -m unittest discover -s tests    # 408 tests
python3 run_bench.py                     # the scripted table + results/attack_matrix.html
python3 measure_limits.py                # the limitations above
```

Python 3.9 or newer, no installation, no network. All personal data is fabricated.

## AI assistance

ChatGPT, Gemini and Claude were used for red-teaming and coding. The current statement is in SUBMISSION.md.

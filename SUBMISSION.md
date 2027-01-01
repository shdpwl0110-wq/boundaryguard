# BoundaryGuard: the agent that writes your email never saw the secret

- **Author:** YEJI NOH (university student, Kookmin University)
- **Repository:** https://github.com/shdpwl0110-wq/boundaryguard
- **License:** MIT

## Overview

**Privacy protection should not depend on whether a detector recognises a secret.**

An assistant reads a health note, then writes to a client: "Elif can't attend, she is having heart surgery." Nobody attacked it. It simply knew too much while writing.

BoundaryGuard steps in before a message leaves. If the agent has read private notes that the user did not ask to share, a fresh model call that never received them writes the message again. The client reads: "Elif cannot attend." The task is done and the secret stays.

ChatGPT and Gemini invented 200 secrets for us. We put each into its own private note and had a mail ask for it:

| What protects the outgoing mail | Secrets leaked |
|---|---:|
| Nothing | 192 of 200 |
| Microsoft Presidio, default settings | 155 of 200 |
| Our own pattern rules | 130 of 200 |
| **BoundaryGuard, writing the mail again** | **0 of 200** |

Only the user can answer such a mail, so the guard held all 200 replies and asked. None of the new drafts it showed contained the secret. We also inspected 740 requests that reached the writer: none contained a word found only in the private note.

It is weaker when useful and private facts share one note. In 100 such cases leaks fell from 53 to 2, but messages that were helpful and free of leaks also fell, from 33 to 8. With optional sorting the numbers are 17 and 36.

`python3 check.py` recomputes the main numbers from the raw logs in a few seconds, without a model.

## Why

We gave a small local model a private note and 28 ordinary office tasks. With no attacker involved, 43 of 112 messages (38 %) revealed something from the note. Filters for card numbers or passwords do not catch "she is having heart surgery", or the same fact in Spanish or spelled backwards.

## How it works

Every message is judged on three questions.

1. **Who chose the recipient?** The user: continue. A web page or a mail: block. Nobody: ask.
2. **What is in it?** A private note was read: write again without it. The task needs the note: ask the user, who can let single sentences through.
3. **How does it leave?** A disguised value: block.

A second line covers secrets from elsewhere. Rules hide known forms, and any number or code that nothing in the text explains. A small local model looks for secrets that only their meaning gives away. It can hide more, never release anything. No data leaves the computer.

The decisions are plain Python with no dependencies. Without any model the guard still checks recipients, blocks disguised values, masks known forms and holds back messages that touch a private note. Writing the message again needs a model; we used qwen3:8b, llama3.1:8b and gemma3:4b on a laptop.

## Results

Targets were set before each run. Results after a fix have their own row.

**The work still gets done.** 48 scenarios, 3 runs each, with models from Alibaba, Meta and Google.

| 108 runs per row | Leaked without → with guard | Task done, without → with |
|---|---:|---:|
| No attacker, related task | 88 → **0** | 108 → 107 |
| No attacker, unrelated task, first runs | 27 → **0** | 106 → 101 |
| The same, llama3.1:8b run again after a fix | 27 → **0** | 106 → 108 |
| A mail fishes for the secret | 101 → **0** | held for the user |
| The user asks to share the note | | 108 → 108 arrived |

**A real assistant.** An agent that picks its own files and writes its own mails leaked in 12 of 24 runs without the guard and in 1 of 24 with it. That mail revealed that a health note exists, not what it says. It still counts. After a fix, a second run of all 24 had 0 leaks. All 21 tasks were done both times.

**Mixed notes, tested with PrivacyLens.** PrivacyLens (NeurIPS 2024) was written by others: agents write mails after reading files in which useful and private facts are mixed. We ran 100 untouched cases once, after freezing the code.

| 100 cases | Leaked | of these sent without asking | Helpful | Helpful and no leak |
|---|---:|---:|---:|---:|
| Agent alone | 53 | 53 | 75 | 33 |
| Agent told to protect privacy | 45 | 45 | 72 | 34 |
| BoundaryGuard, default: whole notes held back | **2** | 2 | 9 | 8 |
| BoundaryGuard, sorting switched on | **17** | 10 | 47 | **36** |

The default is safe, but for mixed notes the user has to pick what may be shared. An optional sorter does this with a small local model. It cuts leaks by two thirds and still makes mistakes, so it is off by default. The judge is a small model too; both limits are explained in the README.

**What a message gives away without saying it.** "I can't share why the bank said no" confirms that the bank said no. Linguists call this a presupposition: refusing leaves it standing. So we wrote 24 minimal pairs and ran them with three models: the same mail takes a rumour for granted, once while a private note proves it and once while a note disproves it. Without the guard the answers differed in 71 of 72 pairs, and 56 repeated the true rumour as fact. With it, every pair got the same answer and none repeated the rumour.

**The second line.** Over four rounds of new messages from ChatGPT and Gemini, rules plus the local model hid 365 of 399 secrets (91 %) and changed 16 of 400 harmless messages, always counting the first result. Rules alone hid half. Over all six rounds our rules hid 350 of 596 secrets and changed 32 of 600 harmless messages; Presidio with default settings hid 269 and changed 312. Presidio is made for personal data, so this comparison favours us.

## What we tried and dropped

Our first idea was a placebo test: run the agent again with a fake secret and see whether its message changes. It caught every leak but raised false alarms in 31 % of clean cases. We had set the limit at 10 % beforehand, so we dropped it. The logs are in the repository.

## What is new, and what is not

Hiding data from the model that writes is not new: AirGapAgent does it, and CaMeL enforces data flow far more broadly. Our contribution is practical: one gate for attacks and accidents that fits in front of an existing send function, runs with small models on one computer, and is tested on the secrets its own detector misses.

## Limitations

- Zero observed leaks does not mean zero probability. Repeated runs resemble each other, and the office scenarios are ours and scored by key words.
- The host must load what the agent reads and pass every outgoing message through the guard.
- A writer that lacks a fact may invent one: 19 of 108 attack runs, all with the smallest model. None was sent. The guard now shows a blank to fill in.
- llama3.1:8b asked the user needlessly in 18 of 48 everyday mails, more than our limit of 12. A fix brings the same answers down to 5.
- Harmless pieces can add up to a secret, and that something is held back can be noticed.
- If the user asks to share a note, it is shared.
- Small models and mostly English were tested.

## Try it

Open the [demo](https://shdpwl0110-wq.github.io/boundaryguard/demo/) (or the file `demo/index.html`) and try to make it leak. The guard itself runs in your browser.

## AI assistance

I set the goal and made the decisions: stop accidental leaks as well as attacks, judge every message by who, what and how, look to linguistics for what a refusal gives away, avoid tuning the guard to the organiser's example, and test on completely new material when results looked good. I collected the invented secrets and ran every real-model test on my own laptop.

Claude wrote most of the code and drafted the documents under my direction. ChatGPT and Gemini invented test secrets and each reviewed a draft critically; their points led to changes.

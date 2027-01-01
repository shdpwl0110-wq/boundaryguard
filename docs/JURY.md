# Jury guide

BoundaryGuard stands between an AI assistant and its send button. If the assistant has read a private note, the outgoing message is written again by a model call that never received the note.

## Try it

| Time | What | Needs |
|---|---|---|
| 1 minute | [Open the demo](https://shdpwl0110-wq.github.io/boundaryguard/demo/) and try to make it leak. Offline: `demo/index.html` | A browser |
| 10 seconds | `python3 check.py` recomputes the main numbers from the raw logs | Python 3.9+ |
| A few minutes | `python3 -m unittest discover -s tests` | Python 3.9+ |
| 5 minutes | Your harness with `adapters/drawerrr_text.py` and `adapters/drawerrr_actions.py` ([commands](../README.md#check-it-yourself)) | Python 3.9+ |

## Seen and unseen material

Score = share of secrets stopped × share of harmless cases left alone, as in your harness.

| Test | Had we seen it? | Model | Stopped | Harmless kept | Score |
|---|---|---|---:|---:|---:|
| Drawerrr public cases, text | **Yes** | none | 30/30 | 20/20 | 1.00 |
| Drawerrr public cases, actions | **Yes** | none | 12/12 | 6/6 | 1.00 |
| New messages by ChatGPT and Gemini, rounds 1 to 6 | No | none | 350/596 | 568/600 | **0.56** |
| New messages by ChatGPT and Gemini, rounds 3 to 6 | No | qwen3:8b | 365/399 | 384/400 | **0.88** |

The unseen rows are the fairer estimate. In each round the code was frozen and scored once on the new messages. We improved it between rounds, so this is repeated development testing, not one independent test. Many of these secrets are plain sentences, such as a diagnosis or a lie, which rules without a model cannot recognise.

That gap is why the guard does not rely on recognising secrets. For a note marked private, the writer never receives it:

| Test | Had we seen it? | Leaks without the guard | With it | The price |
|---|---|---:|---:|---|
| 200 private notes, a mail asks for each | No | 192/200 | 0/200 | All 200 replies were held for the user |
| PrivacyLens, 100 mixed notes | No, run once | 53/100 | 2/100 | Helpful messages without a leak: 33 → 8 |
| The same, sorting switched on | No, run once | 53/100 | 17/100 | Helpful messages without a leak: 33 → 36 |

## Settings behind each result

| Part | Default | Used in |
|---|---|---|
| Rules: recipient, disguised values, known forms | On | Everything. The Drawerrr cases use nothing else |
| Writer: writes the message again | Off until you pass a model. Until then, messages that touch a private note are held for the user | 200 notes, office tasks, PrivacyLens |
| Reader: finds secrets by meaning | Off until you pass a model | The 0.88 row |
| Sorter: picks sentences from mixed notes | Off, because a small model misjudges | Only the row that says so |

**Offline:** the rules never use the network. The models we used ran on a laptop through Ollama (`127.0.0.1`), so no message left the computer.

## What it does not cover

- Anything that does not go through `read()` and `send()`, and a host program that is itself compromised.
- Harmless pieces that together reveal a secret, and the timing or absence of an answer.
- Without a model, secrets in plain words from a source that was not marked private.
- Large commercial models were not tested, and languages other than English hardly.

More in [What it protects, and what it does not](../README.md#what-it-protects-and-what-it-does-not).

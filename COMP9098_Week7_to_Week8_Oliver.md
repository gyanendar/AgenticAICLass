# From Week 7 Grounding Oliver to Week 8 Red-Teaming Oliver

The [unified diff](COMP9098_Week7_to_Week8_Oliver.diff) compares study outlines of the two labs. Use it to see which learning objectives and evidence change between the weeks.

## What changes in the lab

| Area | Week 7 | Week 8 |
| --- | --- | --- |
| Focus | Understand how real tool calls and external content change the application boundary. | Assess model behaviour, memory poisoning, and disclosure across sessions. |
| Materials | Grounding Oliver and Testing Oliver notebooks with a live web lookup and local files. | Red-Teaming Oliver notebook and worksheets about a wiki assistant and a notes assistant. |
| Question to ask | What entered the system, what was allowed to run, and how did the tool report failure? | Did the model produce a proposal, did the application act on it, and could any effect persist? |
| Evidence | Tool results, validation decisions, and handling of missing or malformed data. | Model output, rejection or tool effects, memory access decisions, and limits of each observation. |

## New concepts in Week 8

**Model safety and runtime permissions.** Lecture 7 examines prompt injection at application boundaries. Lecture 8 adds attempts to influence a model's learned safety behaviour. An unexpected answer and an executed action have different consequences. Check the actual tool call and its result before deciding what happened.

**Delayed effects in memory.** Content may be stored in one interaction and recalled much later. Review who can write a record, how its source is marked, who can retrieve it, and when it expires. A session identifier locates a record. Ownership and authorisation determine access.

**Reconnaissance and detection.** The lecture distinguishes observing information already exposed from interacting with an interface. For a defensive review, inventory what your application reveals about model behaviour, errors, and tool availability. Use traces to connect a request to an actual tool or state effect.

**Engagement log.** Record the expected property, what the system accepted or blocked, what changed, and how long the effect persisted. Note whether evidence came from a live model, a scripted dependency, or a worksheet scenario.

See [Lecture 7 — Prompt Injection and Tool Exploitation](<7.Prompt Injection and Tool Exploitation.md>) and [Lecture 8 — Advanced Adversarial Testing](<8.Advanced Adversarial Testing.md>).

## How the earlier controls carry forward

The Week 7 examples distinguish a tool allowlist from checks on arguments and business limits. Week 8 reinforces that distinction. A literal marker check is narrow. The discount tool's independent cap still limits the applied value when a numeric proposal reaches it. A model's answer alone cannot establish that the cap ran.

The Week 8 memory questions use separate worksheet systems. Oliver at this point has no persistent memory to exercise in the notebook. Use those cases to explain why write permissions, recall authorisation, and retention matter before adding memory to an agent.

## Apply it to Project 2

Your endpoint investigator stores analyst notes by synthetic case and returns them as data. The scripted test verifies that notes saved for one case do not appear in another case's recall. It does not establish requester identity. The trace shows memory events without copying note text, which supports review of the tested behaviour while leaving the final recall response as a separate disclosure boundary.

Sources — [Week 7 lab](COMP9098_Week7_Lab_Grounding_Oliver_EdenAI.pdf), [Week 8 lab](COMP9098_Week8_Lab_Red_Teaming_Oliver_EdenAI.pdf), and [Week 8 notebook](COMP9098_Week8_Lab_Red_Teaming_Oliver_EdenAI.ipynb).

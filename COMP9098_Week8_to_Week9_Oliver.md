# From Week 8 Red-Teaming Oliver to Week 9 Testing and Tracing Oliver

The [unified diff](COMP9098_Week8_to_Week9_Oliver.diff) compares study outlines of the two labs. Week 8 asks what the system accepts, blocks, or stores. Week 9 asks how a reviewer could establish what happened from the records.

## What changes in the lab

| Area | Week 8 | Week 9 |
| --- | --- | --- |
| Focus | Model behaviour, tool effects, and memory boundaries. | Scenario-based testing and reconstructing a request from evidence. |
| Materials | Red-Teaming Oliver notebook and worksheets on model behaviour and memory. | Testing and Tracing Oliver notebook, using the staff directory and handbook from Week 7. |
| Implementation | Observe Oliver's existing controls and reason about memory using separate case studies. | Add traced versions of the restaurant loop and helpdesk router alongside the existing versions. |
| Evidence | Compare a model response with the Validator decision or actual tool effect. | Link those events by trace ID and inspect which events earned extra detail. |

See [Lecture 8 — Advanced Adversarial Testing](<8.Advanced Adversarial Testing.md>) and [Lecture 9 — Testing, Traceability and Structured Logging](<9.Testing, Traceability and Structured Logging.md>).

## New concepts in Week 9

**Four scenario types.** A golden-path test checks that ordinary work still succeeds. An edge case checks unusual or malformed input. An adversarial scenario checks whether a security boundary holds. A resilience scenario checks how the agent handles a failed or unavailable dependency. Compare the response, the actual operations, and any state change in each case.

**Structured logging and trace IDs.** Generate one trace ID for the request. Record a step ID and parent step ID, timestamp, participants, intent, and token count where available. These fields let a reviewer connect a proposed action to a validation decision and tool outcome. Structured INFO records make routine events easier to filter and review.

**Smart sampling.** The lecture recommends selectively retaining more detail for low-confidence outcomes, errors, high-risk operations, and a small sample of normal traffic. The lab separates metadata from full payloads. Capturing a high-impact tool event based on tool identity means the decision can still work when the wording varies. Review the sensitivity, access, and retention of any detailed record.

**Automation bias.** A fluent response can hide missing evidence or a failed operation. Surface disagreements and give reviewers enough context to assess the evidence independently.

## Turn last week's observation into evidence

| Question | What the trace can show | What still needs checking |
| --- | --- | --- |
| Did a proposed tool call actually run? | Follow the proposal and validation decision to the corresponding execution event. | Verify that every dispatch path is instrumented before treating a missing event as proof. |
| What bounded the result? | Compare the Validator outcome with the observation returned by the tool. | A log of a capped result establishes the observed effect. It cannot establish requester authority. |
| Who accessed a stored note? | In a memory-enabled system, log the ownership decision and outcome at retrieval. | Oliver's Week 9 notebook has no memory implementation for the worksheet cases. An audit event depends on a real ownership check. |

## Apply it to Project 2

Run one normal investigation and one scripted denial. Record the trace ID for each and compare the Validator and Executor events. Add a failure scenario for the external lookup and verify that the result reports the failure plainly. Your notebook keeps a bounded in-memory metadata trace. The Week 9 lab also demonstrates a separate sampled payload store. Describe the evidence your notebook actually records.

Sources — [Week 8 lab](COMP9098_Week8_Lab_Red_Teaming_Oliver_EdenAI.pdf), [Week 9 lab](COMP9098_Week9_Lab_Testing_and_Tracing_Oliver_EdenAI.pdf), and [Week 9 notebook](COMP9098_Week9_Lab_Testing_and_Tracing_Oliver_EdenAI.ipynb).

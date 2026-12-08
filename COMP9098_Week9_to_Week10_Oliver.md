# From Week 9 Testing and Tracing Oliver to Week 10 Finalizing Oliver

The [unified diff](COMP9098_Week9_to_Week10_Oliver.diff) compares study outlines of the two labs. Week 9 records what happened. Week 10 uses that evidence to assign responsibility, justify controls, and update the threat register.

## What changes in the lab

| Area | Week 9 | Week 10 |
| --- | --- | --- |
| Focus | Test normal operation, edge cases, security boundaries, and dependency failures. | Use the results to support a governance and assurance statement and a residual-risk analysis. |
| Code | Add structured traces and selective payload capture to Oliver's existing workflows. | Reuse the tracing layer. Add a final-response egress scan and a within-session remember and recall path. |
| Evidence | Follow one trace from request to Validator decision or tool outcome. | Inspect the added egress event and the new memory behaviour. Link each finding to its evidence and owner. |
| Deliverable | A reconstructable request trace. | An updated threat register, an accountability and escalation plan, and a justification of design choices. |

See [Lecture 9 — Testing, Traceability and Structured Logging](<9.Testing, Traceability and Structured Logging.md>) and [Lecture 10 — Governance and Assurance](<10.Governance and Assurance.md>).

## What Week 10 adds

**Egress scanning.** Oliver checks outgoing response text for selected credential markers. The notebook tests the check in isolation and adds an egress event to the governed path so a reviewer can see the decision. A marker match demonstrates coverage for that pattern. Other sensitive content can still appear in a response.

**Within-session memory.** Oliver can remember and recall notes across calls in one kernel and expose a memory snapshot for inspection. Memory creates a new trust boundary. A stored note can carry a false claim and later be recalled as plausible text. The Week 10 register therefore adds an open memory-tampering finding. Egress scanning and memory integrity address different risks.

**Accountability and escalation.** Identify who owns each class of decision, what triggers review, and what the reviewer can do. A trace supports review when a named person can interpret it and act. The lab uses the NIST AI RMF functions Govern, Map, Measure, and Manage to connect owners, risks, evidence, and responses.

## Use the trace to justify a decision

1. **Name the decision and boundary.** Oliver checks the user-facing result before returning it.
2. **Name an alternative.** Keeping the protection at input alone would leave the final response without its own check.
3. **Cite evidence.** Link an isolated scanner test and a reconstructed trace that records the egress outcome.
4. **Describe remaining risk.** A pattern-based check covers the selected markers. It cannot verify that a recalled note is accurate or that other sensitive strings will be caught.

## Apply it to Project 2

Your endpoint notebook already uses metadata traces and within-session case notes. It records why it deferred a dedicated final-response scan for the synthetic demo. In the report, explain what evidence supports the outbound restrictions and what remains exposed in responses. Identify who would review a suspected disclosure or misleading note. Use distinct evidence for tool dispatch, memory access, and response handling.

Sources — [Week 9 lab](COMP9098_Week9_Lab_Testing_and_Tracing_Oliver_EdenAI.pdf), [Week 10 lab](COMP9098_Week10_Lab_Finalizing_Oliver_EdenAI.pdf), and [Week 10 notebook](COMP9098_Week10_Lab_Finalizing_Oliver_EdenAI.ipynb).

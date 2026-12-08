# From Week 6 Building a Threat Register to Week 7 Grounding Oliver

The [unified diff](COMP9098_Week6_to_Week7_Oliver.diff) compares the extracted text of the two lab handouts. Week 6 is a paper exercise. Week 7 supplies two notebooks for observation and testing. Its helpdesk scenario adds new tools alongside the earlier simulated restaurant examples.

## What changes in the lab

| Area | Week 6 | Week 7 |
| --- | --- | --- |
| Main task | Identify risks and document them in a threat register. | Observe real tool behaviour and see which checks hold at runtime. |
| Materials | Oliver and Finance Operations Agent case studies. | A live Wikipedia lookup, a staff-directory CSV, and an IT handbook PDF. |
| Evidence | A crosswalk, impact statement, current control, and residual-risk score. | Tool results, validation decisions, and visible handling of errors or empty results. |
| Agent flow | The worksheet analyses the existing Planner, Validator, Executor, and tools. | The helpdesk example uses a small router that selects one tool or none. |

## New concepts in Week 7

- **Genuine external calls.** Wikipedia introduces network latency, missing results, and possible service failure. Check the returned status before relying on a result. The CSV and PDF are real data sources accessed locally.
- **Structured and unstructured retrieval.** The directory filters structured rows by fields such as department or role. The handbook ranks text sections by keyword overlap and returns the best match. Relevance helps select an excerpt. Its source and content still need scrutiny.
- **Indirect prompt injection.** Documents and tool results can carry text written by someone outside the application. Track where that text goes and whether a later model or component could treat it as an instruction.
- **Keyword-argument validation.** The Week 7 real-tool gate checks the tool name. Keyword keys and value types need their own checks. An unexpected keyword can reach the callable and fail instead of being rejected at the intended boundary.

[Lecture 6 — Threat Modelling](<6.Threat Modelling-1 (Continuity + Student Notes).md>) provides the surfaces and register structure. [Lecture 7 — Prompt Injection and Tool Exploitation](<7.Prompt Injection and Tool Exploitation.md>) explains why provenance and scope matter once a tool can return untrusted data or reach an external resource.

## How to turn a register row into evidence

| Week 6 concern | Week 7 observation | What the observation supports |
| --- | --- | --- |
| A tool may fail or return nothing. | The Wikipedia and directory examples include missing or empty results. | Failure handling should be tested alongside a successful lookup. |
| Retrieved content may influence later actions. | The Testing Oliver notebook illustrates retrieved text being returned as data without another model step. | In this flow, no downstream model acts on the returned text. A future model consumer would add a trust boundary. |
| A malformed proposal may reach a tool. | The real-tool validator checks the registered name while leaving keyword shape unchecked. | The allowlist and argument contract are separate controls. Record the argument-validation gap as open. |
| A business limit must hold at execution. | The restaurant example distinguishes a validator decision from the discount tool's cap. | A well-formed number can still exceed policy. Cite the control that actually bounded the effect. |

For a Project 2 report, use one normal lookup and one failure to show that the tool is useful and can fail cleanly. Record what data crossed the boundary, what ran, and what the result established. The handout's examples support the analysis. Record your own results separately.

## Check the source files

The handout expects staff_directory.csv and IT_Support_Handbook_Excerpt.pdf in the notebook's working directory. Both notebooks refer to those files.

Sources — [Week 6 lab](COMP9098_Week6_Lab_Building_a_Threat_Register.pdf), [Week 7 handout](COMP9098_Week7_Lab_Grounding_Oliver_EdenAI.pdf), [Grounding Oliver notebook](COMP9098_Week7_Lab_Grounding_Oliver_EdenAI.ipynb), and [Testing Oliver notebook](COMP9098_Week7_Lab_Testing_Oliver_EdenAI.ipynb).

# From Week 5 Splitting Oliver to Week 6 Building a Threat Register

The [unified diff](COMP9098_Week5_to_Week6_Oliver.diff) compares the extracted text of the two lab handouts. Week 5 builds a runnable agent. Week 6 is a paper exercise that analyses the agent's controls and records its remaining risks. The Week 6 lab requires only the handout.

## What changes in the lab

| Area | Week 5 | Week 6 |
| --- | --- | --- |
| Main task | Split planning from execution and independently check each tool proposal. | Model threats for Oliver and a Finance Operations Agent. |
| Main deliverable | An ordered plan, a per-step Validator and Executor, and a rejection log. | A threat register with mappings, impact, existing controls, and residual-risk scores. |
| Evidence | Run a normal plan and inspect how a rejected step or a bounded discount is handled. | Identify which exact control and test support each finding. Keep gaps open. |
| Scope | The Planner, Validator, Executor, and simulated restaurant tools. | Four surfaces across the design: LLM core, state, tools, and memory. |

## From a control to a finding

Week 5 separates the Planner's authority to propose from the Validator's authority to approve and the Executor's ability to run tools. The completed lab caps the plan at five steps. Its scripted tests show a denied proposal stops execution and records the step number. This is the maker–checker design described in [Lecture 5](<5.Role-Based Design & Control.md>).

Week 6 asks what that evidence establishes and what remains open. A denial with a tool name, arguments, reason, and step number helps reconstruct one plan. The lab still flags **repudiation** because the rejection record does not identify who made the request or when it happened. The five-step limit restricts the number of dispatched steps. A single slow tool or an unavailable model could still disrupt a run. The Week 6 answer key mentions an older turn cap in its availability row. For the completed Week 5 script, cite MAX_PLAN_STEPS.

The discount test illustrates a different boundary. The Validator accepts a correctly shaped numeric proposal. The tool's 0–20% range limits the discount. That provides evidence of a bounded effect. The lab still has no independent verification that the requester is a manager.

## New concepts in Week 6

| Concept | How to use it |
| --- | --- |
| STRIDE | Name the security property threatened, such as identity, integrity, or availability. |
| OWASP LLM Top 10 | Identify the closest LLM application risk and explain any imperfect fit. |
| MITRE ATLAS | Identify the closest adversary tactic or behaviour when the evidence supports it. |
| PASTA impact question | Explain in plain language what the failure would cost or disrupt. |
| Threat tree | Start with an unwanted outcome. OR branches give alternative routes. AND conditions are prerequisites that must all hold. |
| Residual risk vector | Score reversibility, scope, and observability from 1 to 3 after considering controls that already operate. Higher values indicate worse remaining exposure. |

The Finance Operations Agent gives a second case for comparison. Its write access can affect supplier payments, so the register needs to distinguish potential financial impact from the limited effects of Oliver's simulated tools. Treat any proposed verification or approval as future work until evidence shows it exists.

See [Lecture 6 — Threat Modelling Agentic AI Systems](<6.Threat Modelling-1 (Continuity + Student Notes).md>).

## Worked register entry from Week 5 evidence

| Surface | Finding | Mapping | Existing control and evidence | Remaining gap |
| --- | --- | --- | --- | --- |
| State and audit records | A recorded rejection cannot be tied to a requester or time. | STRIDE Repudiation. The answer key suggests OWASP LLM09 and ATLAS Defense Evasion as course crosswalks. These are loose fits for an audit gap without observed adversary action. | The scripted denial records the step, tool, arguments, and reason. | Open. The record lacks caller identity and a timestamp. The answer key uses R3 S2 O3 for its worked register. |

For a Project 2 register, pick one control from your own code, cite a test or trace that exercises it, then state the missing evidence separately. A good row tells the reviewer where the control operates and how far its evidence reaches.

Source files — [Week 5 lab](COMP9098_Week5_Lab_Splitting_Oliver_EdenAI.pdf), [Week 6 lab](COMP9098_Week6_Lab_Building_a_Threat_Register.pdf), and [Week 6 answer key](COMP9098_Week6_Lab_Answer_Key.pdf).

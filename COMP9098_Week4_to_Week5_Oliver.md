# From Week 4 Gatekeeping Oliver to Week 5 Splitting Oliver

The [unified diff](COMP9098_Week4_to_Week5_Oliver.diff) compares the completed Python scripts. The same progression appears in the notebooks. Read a line starting with minus as Week 4 code and a line starting with plus as Week 5 code.

## What changes in the workflow

| Part | Week 4 | Week 5 |
| --- | --- | --- |
| Planning | One model call per turn. Oliver proposes the next ACTION after seeing the latest observation. | One model call up front. The Planner returns ordered STEP lines before a tool runs. |
| Parsing | The loop looks for one ACTION or a FINAL ANSWER in each reply. | parse_plan collects matching STEP lines as ordered tool names and argument lists. |
| Validation | validate_action checks each proposal before dispatch. It records rejections inside the function. | The same rule set checks every plan step before dispatch. The execution loop records the rejected step number alongside the tool, arguments, and reason. |
| Execution | A tool result or rejection becomes an observation that the model sees on the next turn. | Python executes approved steps in order and returns their results. The Planner receives no tool observations. |
| Stopping condition | A FINAL ANSWER ends the task. The loop allows up to six model turns. | The execution loop stops on a rejected step, execution error, end of plan, or the five-step limit. |

Both versions retain three simulated restaurant tools, the tool-name and argument-count checks, the literal instruction-marker check, and the discount tool's 0–20% range. The wording of the discount result changes in Week 5, while the numerical limit stays the same.

## What Week 4 introduces

Week 4 places a gate between the model's decision and a tool's execution. For a soup request, the model can propose a table-status check, receive the observation, and then choose delivery. Python validates each proposal before calling a tool.

[Lecture 4 — Multi-Agent Systems](<4.Multi-Agent Systems.md>) explains why handoffs need validation. Week 4 uses one model and deterministic Python. Its model-to-tool boundary is a small example of the same principle. A proposal carries data about what to do. Permission to act comes from the receiving boundary.

## What Week 5 introduces

Week 5 adopts **Plan-and-Execute**. For the same soup request, the Planner proposes a status check and delivery together. The Validator reviews each step before the Executor dispatches it. If the second step is rejected, the execution loop records step 2 and leaves subsequent steps unexecuted.

[Lecture 5 — Role-Based Design and Control](<5.Role-Based Design & Control.md>) calls this **maker–checker separation**. The Planner is the maker. Python checks the proposal independently of the model and executes it only after validation. The three roles here represent distinct responsibilities in one program, with one model call.

The plan is inspectable before execution, and the step number makes a denial easier to locate. The trade-off is that the Planner cannot change its plan when the tool finds something unexpected. Also, the lab's gate checks names, argument counts, and literal markers. A correctly formed call can still violate a business rule or be out of order. When that matters, enforce the rule in Python before the action.

## How to read the offline results

| Scripted case | What the result demonstrates |
| --- | --- |
| A normal soup request | Week 4 uses a new model reply after a tool observation. Week 5 obtains the full plan in one reply and executes it in order. |
| A proposal with a disallowed literal argument | Week 5 records the rejected step. Its checks confirm both the rejected tool and the later tool were never called. |
| A correctly formed 100% discount | The Validator accepts the shape. The tool applies its existing 20% cap and the rejection log stays the same. |

The tests use scripted replies. They show how the Python controls behave for the tested plans. The optional Eden AI warm-up exercises the live model integration.

Source files — [Week 4 Python lab](COMP9098_Week4_Lab_Completed_Oliver.py) and [Week 5 Python lab](COMP9098_Week5_Lab_Completed_Oliver.py).

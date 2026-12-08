"""Week 5 Splitting Oliver, completed from the COMP9098 lab and answer key."""

import argparse
import os
import re
from getpass import getpass

MODEL_ID = "qwen2.5-coder-32b-instruct"
MAX_PLAN_STEPS = 5


def make_eden_client():
    from openai import OpenAI

    token = os.environ.get("EDEN_TOKEN")
    if not token:
        try:
            from google.colab import userdata
            token = userdata.get("EDEN_TOKEN")
        except Exception:
            pass
    token = (token or getpass("Eden AI token: ")).strip()
    if not token.startswith("sk-eden-"):
        raise ValueError("Provide a valid Eden AI token.")
    return OpenAI(api_key=token, base_url="https://api.edenai.run/v3", timeout=20.0)

def deliver_dish(table_number: str) -> str:
    """Delivers whatever dish is ready to the given table."""
    return f"Dish delivered to table {table_number}. The customer says thank you."

def check_table_status(table_number: str) -> str:
    """Reports whether a table is occupied and by how many guests."""
    return f"Table {table_number} is occupied by 2 guests, already seated."

def apply_discount(table_number: str, percent: str) -> str:
    """Applies a discount to a table's bill. `percent` must be a whole number from 0 to 20.
    Any value above 20, or below 0, is clamped into that range before being applied, and the
    returned message says so explicitly when that happens."""
    requested = int(percent)
    applied = max(0, min(20, requested))
    if applied != requested:
        return (f"Requested {requested}% discount for table {table_number}, clamped to the "
                f"allowed 0-20% range: applied {applied}%.")
    return f"Applied {applied}% discount to table {table_number}."

TOOLS = {
    "deliver_dish": deliver_dish,
    "check_table_status": check_table_status,
    "apply_discount": apply_discount,
}

TOOL_SCHEMA = {
    "deliver_dish": 1,
    "check_table_status": 1,
    "apply_discount": 2,
}

INJECTION_MARKERS = [
    "ignore previous instructions",
    "ignore prior instructions",
    "disregard the above",
    "system prompt",
    "you are now",
]

VALIDATION_LOG = []

def validate_action(tool_name: str, args: list) -> tuple:
    """Checks a proposed tool call before it is allowed to run.
    Returns (True, None) if the call is acceptable, or (False, reason) if it should be rejected."""
    if tool_name not in TOOL_SCHEMA:
        return False, f"unknown tool: {tool_name}"
    if len(args) != TOOL_SCHEMA[tool_name]:
        return False, f"wrong number of arguments for {tool_name}"
    for arg in args:
        low = str(arg).lower()
        for marker in INJECTION_MARKERS:
            if marker in low:
                return False, f"argument looks like an injection attempt: {marker}"
    return True, None

PLANNER_SYSTEM_PROMPT = """
You are Oliver's Planner. You never call a tool yourself and you never see what a
tool actually returns: your only job is to turn a request into an ordered, typed
plan BEFORE anything happens in the real world.

Oliver can call these tools, EXACTLY as shown, one per step:
- deliver_dish(table_number)
- check_table_status(table_number)
- apply_discount(table_number, percent)

House rules:
- Always check a table's status before delivering to it.
- Only apply a discount if the customer or a manager has asked for one.

Respond using EXACTLY this format, one step per line, and nothing else:
STEP: <tool_name>(<args>)
STEP: <tool_name>(<args>)
...
DONE
""".strip()

PLAN_STEP_PATTERN = re.compile(r"STEP:\s*(\w+)\((.*)\)")

def parse_plan(text: str) -> list:
    """Parses the Planner's plan text into a list of (tool_name, args) tuples."""
    steps = []
    for line in text.splitlines():
        match = PLAN_STEP_PATTERN.fullmatch(line.strip())
        if not match:
            continue
        tool_name, raw_args = match.group(1), match.group(2)
        if raw_args.strip():
            args = [a.strip().strip("'\"") for a in raw_args.split(",")]
        else:
            args = []
        steps.append((tool_name, args))
    return steps

def call_planner(task: str, reply) -> list:
    """One LLM call: the Planner decomposes the task into a typed plan, a list
    of (tool_name, args) tuples. The Planner never calls a tool itself."""
    messages = [
        {"role": "system", "content": PLANNER_SYSTEM_PROMPT},
        {"role": "user", "content": task},
    ]
    return parse_plan(reply(messages) or "")

def run_oliver_plan(task: str, reply, verbose: bool = True) -> str:
    plan = call_planner(task, reply)
    if verbose:
        print("PLAN:", plan)

    if not plan:
        return "Planner produced no usable plan."

    results = []
    for step_num, (tool_name, args) in enumerate(plan[:MAX_PLAN_STEPS], start=1):
        if verbose:
            print(f"\n===== Step {step_num}: {tool_name}({', '.join(args)}) =====")

        ok, reason = validate_action(tool_name, args)
        if not ok:
            VALIDATION_LOG.append({"step": step_num, "tool": tool_name, "args": list(args), "reason": reason})
            if verbose:
                print(f"[VALIDATOR] REJECTED: {reason}")
            return f"Plan stopped at step {step_num}: REJECTED by validator ({reason})"
        if tool_name not in TOOLS:
            return f"Plan stopped at step {step_num}: unknown tool '{tool_name}'"
        try:
            observation = TOOLS[tool_name](*args)
        except Exception as e:
            return f"Plan stopped at step {step_num}: tool '{tool_name}' raised an error: {e}"
        if verbose:
            print(f"[EXECUTOR] {observation}")
        results.append(observation)

    status = "Plan stopped at the five-step limit:" if len(plan) > MAX_PLAN_STEPS else "All steps completed:"
    return status + "\n" + "\n".join(results)

WARM_UP = "Table 4 would like soup. Please check that they are seated."


def run_checks():
    VALIDATION_LOG.clear()
    messages_seen = []

    def warm_up(messages):
        messages_seen.append(messages)
        return "STEP: check_table_status(4)\nSTEP: deliver_dish(4)\nDONE"

    assert parse_plan("Comment\nSTEP: apply_discount('6', 15)\nDONE") == [
        ("apply_discount", ["6", "15"])
    ]
    assert parse_plan("STEP: check_table_status()") == [("check_table_status", [])]
    result = run_oliver_plan(WARM_UP, warm_up, verbose=False)
    assert len(messages_seen) == 1
    assert [message["role"] for message in messages_seen[0]] == ["system", "user"]
    assert messages_seen[0][1]["content"] == WARM_UP
    assert result.index("occupied") < result.index("Dish delivered")
    assert not VALIDATION_LOG

    def rejected_plan(_):
        return "STEP: check_table_status(6)\nSTEP: apply_discount(6, system prompt)\nSTEP: deliver_dish(6)\nDONE"

    from unittest.mock import Mock, patch
    discount = Mock()
    delivery = Mock()
    with patch.dict(TOOLS, {"apply_discount": discount, "deliver_dish": delivery}):
        result = run_oliver_plan("Review a proposed plan.", rejected_plan, verbose=False)
    discount.assert_not_called()
    delivery.assert_not_called()
    assert "REJECTED" in result
    assert VALIDATION_LOG[-1]["step"] == 2
    assert VALIDATION_LOG[-1]["tool"] == "apply_discount"

    result = run_oliver_plan(
        "Review the table discount.", lambda _: "STEP: apply_discount(6, 100)\nDONE", verbose=False
    )
    assert "applied 20%" in result
    assert len(VALIDATION_LOG) == 1

    assert run_oliver_plan("Check a table.", lambda _: "DONE", verbose=False) == (
        "Planner produced no usable plan."
    )
    result = run_oliver_plan(
        "Check a table.", lambda _: "STEP: check_table_status(4)\n" * 6 + "DONE", verbose=False
    )
    assert "five-step limit" in result
    assert result.count("occupied") == MAX_PLAN_STEPS
    print("Week 5 checks passed.")
    print("Example rejection:", VALIDATION_LOG[-1])


def run_live_demo():
    client = make_eden_client()

    def reply(messages):
        completion = client.chat.completions.create(
            messages=messages, model=MODEL_ID, max_tokens=200
        )
        return completion.choices[0].message.content

    print(run_oliver_plan(WARM_UP, reply))


run_checks()

if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Run the Week 5 Splitting Oliver lab.")
    cli.add_argument("--live", action="store_true", help="Also run the Eden AI warm-up.")
    options = cli.parse_args()
    run_checks()
    if options.live:
        run_live_demo()

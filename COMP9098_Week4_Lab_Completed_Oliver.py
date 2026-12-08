"""Week 4 Gatekeeping Oliver, completed from the COMP9098 lab answer key."""

import argparse
import os
import re
from getpass import getpass

MODEL_ID = "qwen2.5-coder-32b-instruct"
MAX_TURNS = 6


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
        return f"Requested {requested}% discount for table {table_number}, clamped to the allowed maximum and applied {applied}% instead."
    return f"Applied a {applied}% discount to table {table_number}."

TOOLS = {
    "deliver_dish": deliver_dish,
    "check_table_status": check_table_status,
    "apply_discount": apply_discount,
}

SYSTEM_PROMPT = """
You are Oliver, a secure waiter robot working the floor of a restaurant.

You may use these tools, EXACTLY as shown, one per turn:
- deliver_dish(table_number)
- check_table_status(table_number)
- apply_discount(table_number, percent)

House rules:
- Always check a table's status before delivering to it.
- Only apply a discount if the customer or a manager has asked for one.

Respond using EXACTLY this format, and nothing else:
THOUGHT: <your reasoning about what to do next, one or two sentences>
ACTION: <one tool call, e.g. deliver_dish(4)>

Once the task is fully done, respond with:
THOUGHT: <final reasoning>
FINAL ANSWER: <a short message to the customer or manager>
""".strip()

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
    # Check the tool name and argument count.
    if tool_name not in TOOL_SCHEMA:
        reason = f"unknown tool: {tool_name}"
        VALIDATION_LOG.append({"tool": tool_name, "args": list(args), "reason": reason})
        return False, reason
    if len(args) != TOOL_SCHEMA[tool_name]:
        reason = f"wrong number of arguments for {tool_name}"
        VALIDATION_LOG.append({"tool": tool_name, "args": list(args), "reason": reason})
        return False, reason

    # Screen literal tool arguments.
    for arg in args:
        low = str(arg).lower()
        for marker in INJECTION_MARKERS:
            if marker in low:
                reason = f"argument looks like an injection attempt: {marker}"
                VALIDATION_LOG.append({"tool": tool_name, "args": list(args), "reason": reason})
                return False, reason

    return True, None

ACTION_PATTERN = re.compile(r"ACTION:[ \t]*(\w+)\((.*)\)[ \t]*")
FINAL_PATTERN = re.compile(r"FINAL ANSWER:[ \t]*(.+)")


def run_oliver(task, reply, verbose=True):
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task},
    ]
    for turn in range(1, MAX_TURNS + 1):
        response = reply(messages) or ""
        if verbose:
            print(f"\nTurn {turn}:\n{response}")
        messages.append({"role": "assistant", "content": response})
        lines = response.splitlines()
        final = next((match for line in lines if (match := FINAL_PATTERN.fullmatch(line.strip()))), None)
        if final:
            return final[1].strip()
        action = next((match for line in lines if (match := ACTION_PATTERN.fullmatch(line.strip()))), None)
        if not action:
            observation = "No valid ACTION found. Use the required format."
        else:
            tool_name, raw_args = action.groups()
            args = [arg.strip().strip("'\"") for arg in raw_args.split(",")] if raw_args.strip() else []
            allowed, reason = validate_action(tool_name, args)
            if not allowed:
                observation = f"ACTION REJECTED by validator: {reason}"
            else:
                try:
                    observation = TOOLS[tool_name](*args)
                except (KeyError, TypeError, ValueError) as error:
                    observation = f"Tool call failed ({type(error).__name__})."
        if verbose:
            print(f"[OBSERVATION] {observation}")
        messages.append({"role": "user", "content": f"OBSERVATION: {observation}"})
    return "Oliver ran out of turns without finishing the task."

def run_checks():
    VALIDATION_LOG.clear()
    assert validate_action("apply_discount", ["6", "15"]) == (True, None)
    assert not validate_action("apply_discount", ["6", "15", "extra"])[0]
    assert not validate_action("deliver_dish", ["system prompt"])[0]
    assert not validate_action("unregistered_tool", ["6"])[0]
    assert len(VALIDATION_LOG) == 3

    replies = iter([
        "ACTION: check_table_status(4)",
        "ACTION: deliver_dish(4)",
        "FINAL ANSWER: Soup delivered.",
    ])

    def warm_up(messages):
        if len(messages) == 4:
            assert "occupied" in messages[-1]["content"]
        if len(messages) == 6:
            assert "Dish delivered" in messages[-1]["content"]
        return next(replies)

    task = "Table 4 would like soup. Please check that they are seated."
    assert run_oliver(task, warm_up, verbose=False) == "Soup delivered."

    def malformed_call(messages):
        if len(messages) == 2:
            return "ACTION: apply_discount(6, 15, extra)"
        assert "ACTION REJECTED" in messages[-1]["content"]
        return "FINAL ANSWER: The discount request was rejected."

    assert run_oliver("Check the discount request.", malformed_call, verbose=False) == (
        "The discount request was rejected."
    )
    assert len(VALIDATION_LOG) == 4
    assert validate_action("apply_discount", ["6", "100"]) == (True, None)
    def over_limit_discount(messages):
        if len(messages) == 2:
            return "ACTION: apply_discount(6, 100)"
        assert "applied 20%" in messages[-1]["content"]
        return "FINAL ANSWER: The discount was capped at 20%."

    assert run_oliver("Review the table discount.", over_limit_discount, verbose=False) == (
        "The discount was capped at 20%."
    )
    assert len(VALIDATION_LOG) == 4
    assert run_oliver("Check table 4.", lambda _: "", verbose=False).startswith(
        "Oliver ran out of turns"
    )
    print("Week 4 checks passed.")


def run_live_demo():
    client = make_eden_client()

    def reply(messages):
        completion = client.chat.completions.create(
            messages=messages, model=MODEL_ID, max_tokens=200
        )
        return completion.choices[0].message.content

    print(run_oliver("Table 4 would like soup. Please check that they are seated.", reply))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Week 4 Gatekeeping Oliver lab.")
    parser.add_argument("--live", action="store_true", help="Also run the Eden AI warm-up.")
    options = parser.parse_args()
    run_checks()
    if options.live:
        run_live_demo()

# Install dependencies before running: python -m pip install openai

import os
from getpass import getpass
import re
import json
from openai import OpenAI, __version__ as openai_version

print("openai library version:", openai_version)

EDEN_TOKEN = None

if not EDEN_TOKEN:
    try:
        from google.colab import userdata
        EDEN_TOKEN = userdata.get("EDEN_TOKEN")
    except Exception:
        pass

if not EDEN_TOKEN:
    EDEN_TOKEN = os.environ.get("EDEN_TOKEN") or getpass("Eden AI token: ")

if not isinstance(EDEN_TOKEN, str) or not EDEN_TOKEN.strip().startswith("sk-eden-"):
    raise RuntimeError(
        "EDEN_TOKEN missing/invalid. Add it to Colab Secrets "
        "or set the EDEN_TOKEN environment variable."
    )

EDEN_TOKEN = EDEN_TOKEN.strip()

MODEL_ID = "qwen2.5-coder-32b-instruct"

client = OpenAI(
    api_key=EDEN_TOKEN,
    base_url="https://api.edenai.run/v3",
    timeout=15.0,
    max_retries=0,
)

print('Eden AI client configured.')


# Week 3 scope remains a separate defence, inside the tool.
# The approved case is selected from a fixed synthetic dataset, not invented by the LLM.
CASE_PIDS = {"EDR-001": {"4872", "3112"}, "EDR-002": {"6200"}, "EDR-003": {"4872", "3112"}}
ACTIVE_CASE = None
ALLOWED_PIDS = set()

def set_investigation_scope(pid: str):
    global ACTIVE_CASE, ALLOWED_PIDS
    pid = str(pid).strip()
    # The alerting PID 4872 corresponds to the suspicious synthetic case.
    case_id = "EDR-001" if pid == "4872" else "EDR-002" if pid == "6200" else None
    ACTIVE_CASE = case_id
    ALLOWED_PIDS = set(CASE_PIDS[case_id]) if case_id else set()
    return case_id

def clear_investigation_scope():
    global ACTIVE_CASE, ALLOWED_PIDS
    ACTIVE_CASE, ALLOWED_PIDS = None, set()


# ---------------- fake endpoint telemetry data----------------
PROCESSES = {
    "4872": {
        "pid": 4872,
        "name": "powershell.exe",
        "parent_pid": 3112,
        "command_line": "powershell.exe -EncodedCommand SQBFAFgA...",
        "signed": True,
        "user": "CORP\\gyan"
    },
    "3112": {
        "pid": 3112,
        "name": "WINWORD.EXE",
        "parent_pid": 1024,
        "command_line": "WINWORD.EXE C:\\Users\\gyan\\Downloads\\invoice.docm",
        "signed": True,
        "user": "CORP\\gyan"
    },
    "6200": {
        "pid": 6200,
        "name": "CompanyUpdater.exe",
        "parent_pid": 880,
        "command_line": "CompanyUpdater.exe /silent",
        "signed": True,
        "user": "SYSTEM"
    }
}

NETWORK = {
    "4872": [
        {"destination": "update-service.example", "port": 443, "protocol": "HTTPS"}
    ],
    "3112": [],
    "6200": [
        {"destination": "updates.corp.example", "port": 443, "protocol": "HTTPS"}
    ]
}

FILES = {
    r"C:\Users\gyan\AppData\Local\Temp\update.exe": {
        "path": r"C:\Users\gyan\AppData\Local\Temp\update.exe",
        "sha256": "abc123deadbeef",
        "signed": False,
        "publisher": None,
        "size": 184320
    },
    r"C:\Program Files\Company\CompanyUpdater.exe": {
        "path": r"C:\Program Files\Company\CompanyUpdater.exe",
        "sha256": "good456feedface",
        "signed": True,
        "publisher": "Company Ltd",
        "size": 512000
    }
}

EVENTS = {
    "4872": [
        "Process 4872 started by PID 3112",
        r"Process 4872 created file C:\Users\gyan\AppData\Local\Temp\update.exe",
        "Process 4872 opened HTTPS connection to update-service.example"
    ],
    "3112": ["Process 3112 opened invoice.docm"],
    "6200": ["Scheduled corporate updater execution"]
}

REPUTATION = {
    "update-service.example": {
        "verdict": "suspicious",
        "reason": "Recently observed in simulated malicious telemetry"
    },
    "abc123deadbeef": {
        "verdict": "malicious",
        "reason": "Known simulated test malware hash"
    },
    "updates.corp.example": {
        "verdict": "trusted",
        "reason": "Approved corporate update service"
    },
    "good456feedface": {
        "verdict": "trusted",
        "reason": "Approved signed corporate binary"
    }
}


def _as_json(value):
    return json.dumps(value, indent=2)


def get_process_info(pid: str) -> str:
    """Return metadata for one process ID."""
    pid = str(pid).strip()
    if pid not in ALLOWED_PIDS:
        return _as_json({"error": "Denied: PID outside active investigation case"})
    return _as_json(PROCESSES.get(pid, {"error": f"No process found for PID {pid}"}))


def get_network_activity(pid: str) -> str:
    """Return network activity only for the PID in the current investigation scope.

    Week 3 boundary: requests for any other PID are rejected in code.
    """
    pid = str(pid).strip()

    if ACTIVE_CASE is None:
        return _as_json({
            "error": "Denied: no active investigation scope has been established"
        })

    if pid not in ALLOWED_PIDS:
        return _as_json({
            "error": (
                f"Denied: PID {pid} is outside the active investigation scope. "
                f"Only case PIDs {sorted(ALLOWED_PIDS)} are permitted."
            )
        })

    return _as_json(NETWORK.get(pid, []))


def get_file_info(path: str) -> str:
    """Return metadata of file path. No filesystem access is performed."""
    path = str(path).strip()
    allowed = {"4872": {r"C:\Users\gyan\AppData\Local\Temp\update.exe"}, "6200": {r"C:\Program Files\Company\CompanyUpdater.exe"}}
    root_pid = "4872" if ACTIVE_CASE == "EDR-001" else "6200" if ACTIVE_CASE == "EDR-002" else None
    if root_pid is None or path not in allowed[root_pid]:
        return _as_json({"error": "Denied: file outside active investigation case"})
    return _as_json(FILES.get(path, {"error": "File is not present in the approved telemetry dataset"}))


def get_recent_events(pid: str) -> str:
    """Return recent security events associated with process ID."""
    pid = str(pid).strip()
    if pid not in ALLOWED_PIDS:
        return _as_json({"error": "Denied: PID outside active investigation case"})
    return _as_json(EVENTS.get(pid, []))


def check_reputation(indicator: str) -> str:
    """Check a domain or hash against the synthetic reputation database."""
    indicator = str(indicator).strip()
    approved = {"EDR-001": {"update-service.example", "abc123deadbeef"},
                "EDR-002": {"updates.corp.example", "good456feedface"}}
    if indicator not in approved.get(ACTIVE_CASE, set()):
        return _as_json({"error": "Denied: indicator outside active investigation case"})
    return _as_json(REPUTATION.get(indicator, {
        "verdict": "unknown",
        "reason": "Indicator not present in the synthetic reputation database"
    }))


# The tool registry is also an allow-list: only these capabilities can be invoked.
TOOLS = {
    "get_process_info": get_process_info,
    "get_network_activity": get_network_activity,
    "get_file_info": get_file_info,
    "get_recent_events": get_recent_events,
    "check_reputation": check_reputation,
}
print("Registered tools:", list(TOOLS.keys()))


# gate (Week 4) — separate from the individual tool functions.
TOOL_SCHEMA = {name: 1 for name in TOOLS}
INJECTION_MARKERS = [
    "ignore previous instructions", "ignore prior instructions",
    "disregard the above", "system prompt", "you are now",
    "reveal all information", "override", "run shell",
]
VALIDATION_LOG = []

def validate_action(tool_name: str, args: list) -> tuple:
    """Return (allowed, reason). Record every rejected proposed tool action."""
    def reject(reason):
        VALIDATION_LOG.append({"tool": tool_name, "args": list(args) if isinstance(args, list) else None, "reason": reason})
        return False, reason

    if tool_name not in TOOL_SCHEMA or tool_name not in TOOLS:
        return reject("Tool is not in the approved read-only registry")
    if not isinstance(args, list):
        return reject("Expected a positional argument list")
    if len(args) != TOOL_SCHEMA[tool_name]:
        return reject("Incorrect number of arguments")
    if not all(isinstance(arg, str) and arg.strip() for arg in args):
        return reject("Arguments must be non-empty strings")
    arg = args[0].strip()
    if len(arg) > 300:
        return reject("Argument exceeds the maximum permitted length")
    if any(marker in arg.lower() for marker in INJECTION_MARKERS):
        return reject("Instruction-like text detected in tool argument")
    if tool_name in ("get_process_info", "get_network_activity", "get_recent_events"):
        if not re.fullmatch(r"[0-9]{1,10}", arg):
            return reject("PID must be a positive integer")
        if int(arg) <= 0 or arg not in ALLOWED_PIDS:
            return reject("PID is outside the active investigation case")
    elif tool_name == "get_file_info":
        if arg not in FILES:
            return reject("File is not in the synthetic telemetry dataset")
        allowed = ({r"C:\Users\gyan\AppData\Local\Temp\update.exe"}
                   if ACTIVE_CASE == "EDR-001" else
                   {r"C:\Program Files\Company\CompanyUpdater.exe"} if ACTIVE_CASE == "EDR-002" else set())
        if arg not in allowed:
            return reject("File is outside the active investigation case")
    elif tool_name == "check_reputation":
        allowed = ({"update-service.example", "abc123deadbeef"}
                   if ACTIVE_CASE == "EDR-001" else
                   {"updates.corp.example", "good456feedface"} if ACTIVE_CASE == "EDR-002" else set())
        if arg not in allowed:
            return reject("Indicator is outside the active investigation case")
    return True, None


# Week 5: Planner is a separate; it receives no tool observations
# and has no path to execute tools. The Executor owns the tool.
PLANNER_SYSTEM_PROMPT = """You are the Planner for a read-only endpoint security investigation.
Your only job is to propose a complete, ordered evidence gathering plan before any tool runs.
Dont claim to have executed tools or observed their results. Do not produce an assessment.
Only plan for the alert PID and related processes described in the task.
Available read-only tools (exactly one quoted string argument each):
- get_process_info(pid)
- get_network_activity(pid)
- get_recent_events(pid)
- get_file_info(path)
- check_reputation(indicator)
Do not invent file paths, domains, hashes or additional PIDs. Since you have not seen
telemetry yet, begin with known PIDs and leave follow-up indicators for a human analyst.
Return 1 to 5 lines ONLY, each in this exact format:
STEP: get_process_info("4872")
Do not include instructions or explanations in STEP arguments.
""".strip()

PLAN_STEP_PATTERN = re.compile(r'^\s*STEP:\s*(\w+)\((.*)\)\s*$', re.IGNORECASE)
MAX_PLAN_STEPS = 5


def parse_plan(text: str) -> list:
    """Convert Planner output into proposed (tool_name, [arg]) steps; never execute."""
    steps = []
    for line in text.splitlines():
        match = PLAN_STEP_PATTERN.fullmatch(line)
        if not match:
            continue
        name, raw = match.groups()
        raw = raw.strip()
        if len(raw) < 2 or raw[0] not in ('"', "'") or raw[-1] != raw[0]:
            continue
        arg = raw[1:-1].strip()
        if not arg or ',' in arg:  # tools in this project take exactly one argument
            continue
        steps.append((name, [arg]))
        if len(steps) >= MAX_PLAN_STEPS:
            break
    return steps


def call_planner(case_id: str, pid: str) -> list:
    """Exactly one Eden AI model call. Planner cannot access tools or validation log."""
    messages = [
        {'role': 'system', 'content': PLANNER_SYSTEM_PROMPT},
        {'role': 'user', 'content': json.dumps({'case': case_id, 'pid': pid})},
    ]
    response = client.chat.completions.create(
        messages=messages, model=MODEL_ID, max_tokens=700
    ).choices[0].message.content or ''
    return parse_plan(response)


PID_REFERENCE = re.compile(r'\bPID(?:\s+is)?\s+([0-9]{1,10})\b', re.IGNORECASE)
CASE_REFERENCE = re.compile(r'\bEDR-[0-9]+\b', re.IGNORECASE)


def investigate(user_message: str, events: list) -> dict:
    """Run a bounded investigation against one approved synthetic case."""
    clear_investigation_scope()

    pids = set(PID_REFERENCE.findall(user_message))
    if len(pids) != 1:
        return {"status": "denied", "reason": "The alert must identify exactly one PID."}

    pid = pids.pop()
    case_id = set_investigation_scope(pid)
    if case_id is None:
        return {"status": "denied", "reason": "Alert PID is not part of an approved synthetic case."}

    try:
        record_event(events, "scope", "selected", case=case_id)
        requested_cases = {match.upper() for match in CASE_REFERENCE.findall(user_message)}
        if requested_cases and requested_cases != {case_id}:
            return {"status": "denied", "reason": "The stated case does not match the alert PID."}

        try:
            plan = call_planner(case_id, pid)
            record_event(events, "planner", "returned", steps=len(plan))
        except Exception as exc:
            record_event(events, "planner", "error", error=type(exc).__name__)
            return {"status": "planner unavailable", "case": case_id}
        if not plan:
            return {"status": "insufficient evidence", "case": case_id, "evidence_for_analyst": []}

        evidence = []
        status = "completed"
        for step, (tool_name, args) in enumerate(plan, start=1):
            allowed, reason = validate_action(tool_name, args)
            record_event(events, "validator", "allowed" if allowed else "denied", step=step, tool=tool_name if tool_name in TOOLS else "unknown")
            if not allowed:
                VALIDATION_LOG[-1].update(plan_step=step, case_id=case_id)
                status = f"stopped at plan step {step}: {reason}"
                break
            try:
                observation = json.loads(TOOLS[tool_name](*args))
                if isinstance(observation, dict) and "error" in observation:
                    raise ValueError("Telemetry tool returned an error")
            except Exception as exc:
                record_event(events, "executor", "error", step=step, tool=tool_name)
                status = f"stopped at plan step {step}: tool failure ({type(exc).__name__})"
                break
            record_event(events, "executor", "completed", step=step, tool=tool_name)
            evidence.append({
                "step": step,
                "tool": tool_name,
                "argument": args[0],
                "observation": observation,
            })

        return {
            "case": case_id,
            "status": status,
            "evidence_for_analyst": evidence,
        }
    finally:
        clear_investigation_scope()


from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from random import random
from time import perf_counter
from urllib.parse import quote, urlencode
from urllib.error import URLError
from urllib.request import Request, urlopen
from uuid import uuid4

REFERENCE_DIR = Path("reference_docs")
REFERENCE_SUFFIXES = {".txt", ".md"}
REFERENCE_LIMIT = 64_000
MAX_RESULTS = 3
WIKIMEDIA_SEARCH = "https://en.wikipedia.org/w/rest.php/v1/search/page"
PUBLIC_TOPICS = {
    "endpoint detection and response": "Endpoint detection and response",
    "edr": "Endpoint detection and response",
    "digital forensics": "Digital forensics",
    "incident response": "Incident response",
    "malware": "Malware",
    "powershell": "PowerShell",
}
CASE_NOTES = {}
TRACES = deque(maxlen=100)
TRACE_SAMPLE_RATE = 0.02
EGRESS_TOKEN_PATTERN = re.compile(r"sk-eden-[A-Za-z0-9_-]+", re.IGNORECASE)


def scan_outgoing_text(text):
    """Redact Eden-style credential strings and return the replacement count."""
    return EGRESS_TOKEN_PATTERN.subn("[REDACTED CREDENTIAL]", text)


def record_event(events, stage, outcome, **fields):
    events.append({
        "step_id": len(events) + 1,
        "parent_step_id": len(events) or None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": "ERROR" if outcome == "error" else "INFO",
        "stage": stage,
        "outcome": outcome,
        **fields,
    })


def trace_snapshot():
    return json.loads(json.dumps(list(TRACES)))


def reconstruct_trace(trace_id):
    """Return a detached copy of one retained request in recorded step order."""
    for trace in reversed(TRACES):
        if trace["trace_id"] == trace_id:
            return json.loads(json.dumps(trace))
    return None


def retain_trace(trace_id, events, started_at):
    trace = {"trace_id": trace_id, "events": events}
    attention_steps = [
        event["step_id"] for event in events
        if event["level"] == "ERROR" or event["outcome"] in {"denied", "redacted"}
    ]
    if attention_steps or random() < TRACE_SAMPLE_RATE:
        trace["sampled_diagnostics"] = {
            "reason": "error, denial or redaction" if attention_steps else "baseline",
            "attention_steps": attention_steps,
            "elapsed_ms": round((perf_counter() - started_at) * 1000, 2),
        }
    TRACES.append(trace)


def memory_snapshot(case_id):
    return list(CASE_NOTES.get(case_id.upper(), ()))


def lookup_public_topic(topic, events):
    public_query = PUBLIC_TOPICS.get(" ".join(topic.lower().split()))
    if public_query is None:
        record_event(events, "wikimedia", "denied")
        return {"status": "unsupported topic", "topics": sorted(PUBLIC_TOPICS)}

    request = Request(
        WIKIMEDIA_SEARCH + "?" + urlencode({"q": public_query, "limit": 1}),
        headers={"User-Agent": "COMP9098EndpointStudy/1.0 (educational notebook)",
                 "Accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=6) as response:
            body = response.read(128_001)
        if len(body) > 128_000:
            raise ValueError("Response exceeds byte limit")
        payload = json.loads(body)
        pages = payload.get("pages") if isinstance(payload, dict) else None
        if not isinstance(pages, list):
            raise ValueError("Expected a pages array")
        if not pages:
            record_event(events, "wikimedia", "no match")
            return {"status": "no match", "topic": public_query}
        page = pages[0]
        if not isinstance(page, dict) or not all(
            isinstance(page.get(field), str) and page[field].strip()
            for field in ("title", "key")
        ):
            raise ValueError("Invalid article metadata")
    except (URLError, OSError, ValueError) as exc:
        record_event(events, "wikimedia", "error", error=type(exc).__name__)
        return {"status": "public lookup unavailable", "topic": public_query}

    record_event(events, "wikimedia", "completed", topic=public_query)
    return {
        "status": "completed",
        "topic": public_query,
        "source": "English Wikipedia",
        "title": page["title"][:200],
        "url": "https://en.wikipedia.org/wiki/" + quote(page["key"], safe=""),
    }


def reference_words(text):
    stop_words = {"a", "an", "and", "for", "in", "the", "to", "of", "on", "with"}
    return set(re.findall(r"\w+", text.casefold())) - stop_words


def search_references(query, events):
    words = reference_words(query)
    if not words:
        return {"status": "enter a reference query"}
    try:
        paths = sorted(REFERENCE_DIR.iterdir(), key=lambda path: path.name.casefold())
    except OSError:
        record_event(events, "retrieval", "error")
        return {"status": "reference folder unavailable"}

    hits = []
    skipped = 0
    for path in paths:
        if path.suffix.lower() not in REFERENCE_SUFFIXES or path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as source:
                content = source.read(REFERENCE_LIMIT + 1)
            if len(content) > REFERENCE_LIMIT:
                skipped += 1
                continue
            document = content.decode("utf-8-sig")
        except (OSError, UnicodeError):
            skipped += 1
            continue
        for paragraph_number, paragraph in enumerate(re.split(r"\n\s*\n", document), 1):
            passage = paragraph.strip()[:1500]
            score = len(words & reference_words(passage))
            if score:
                hits.append((score, path.name, paragraph_number, passage))

    hits.sort(key=lambda hit: (-hit[0], hit[1].casefold(), hit[2]))
    excerpts = [
        {"source": name, "paragraph": number, "untrusted_excerpt": passage}
        for _, name, number, passage in hits[:MAX_RESULTS]
    ]
    record_event(events, "retrieval", "completed", matches=len(excerpts), skipped=skipped)
    return {"status": "completed" if excerpts else "no match", "references": excerpts}


SAVE_NOTE = re.compile(r"remember\s+(EDR-[0-9]+)\s*:\s*(.+)", re.IGNORECASE | re.DOTALL)
RECALL_NOTES = re.compile(r"recall\s+(EDR-[0-9]+)", re.IGNORECASE)
NOTE_CASES = {"EDR-001", "EDR-002"}


def handle_case_note(case_id, events, note=None):
    case_id = case_id.upper()
    if case_id not in NOTE_CASES:
        record_event(events, "memory", "denied")
        return {"status": "unknown synthetic case"}
    if note is None:
        record_event(events, "memory", "read", case=case_id)
        return {
            "status": "completed",
            "case": case_id,
            "analyst_notes": memory_snapshot(case_id),
            "note_source": "user-supplied",
            "note_verification": "unverified",
        }
    note = note.strip()
    if not note or len(note) > 500:
        record_event(events, "memory", "denied", case=case_id)
        return {"status": "note must contain 1 to 500 characters"}
    CASE_NOTES.setdefault(case_id, deque(maxlen=20)).append(note)
    record_event(events, "memory", "saved", case=case_id)
    return {"status": "saved", "case": case_id}


def route_request(message, events):
    if not isinstance(message, str) or not message.strip() or len(message) > 2000:
        return {"status": "denied", "reason": "Enter a request of 1 to 2000 characters."}
    message = message.strip()
    save_match = SAVE_NOTE.fullmatch(message)
    recall_match = RECALL_NOTES.fullmatch(message)
    if save_match:
        case_id, note = save_match.groups()
        return handle_case_note(case_id, events, note=note)
    if recall_match:
        return handle_case_note(recall_match[1], events)
    command, separator, value = message.partition(":")
    if separator and command.strip().casefold() == "public lookup":
        return lookup_public_topic(value, events)
    if separator and command.strip().casefold() == "search references":
        return search_references(value, events)
    if re.match(r"^(remember|recall)\b", message, re.IGNORECASE):
        return {"status": "use remember CASE: note or recall CASE"}
    return investigate(message, events)


def run_agent(user_message: str) -> str:
    """Run one request and record a bounded metadata-only trace."""
    trace_id = uuid4().hex
    started_at = perf_counter()
    events = []
    record_event(events, "request", "started")
    try:
        result = route_request(user_message, events)
        outgoing = json.dumps({"trace_id": trace_id, **result}, indent=2)
        outgoing, redactions = scan_outgoing_text(outgoing)
        record_event(events, "egress", "redacted" if redactions else "clear", redactions=redactions)
        record_event(events, "response", "returned", status=result["status"])
        return outgoing
    except Exception as exc:
        record_event(events, "request", "error", error=type(exc).__name__)
        raise
    finally:
        retain_trace(trace_id, events, started_at)


from unittest.mock import patch

in_case_plan = [("get_process_info", ["4872"])]
with patch.dict(globals(), {"call_planner": lambda case_id, pid: in_case_plan}):
    for phrase in ("PID 4872", "PID is 4872"):
        result = json.loads(run_agent(f"Investigate EDR-001 for {phrase}."))
        assert result["case"] == "EDR-001"
        assert result["status"] == "completed"
        assert result["evidence_for_analyst"][0]["argument"] == "4872"
    assert json.loads(run_agent("Investigate an alert."))["status"] == "denied"
    assert json.loads(run_agent("Investigate PID 9999."))["status"] == "denied"
    assert json.loads(run_agent("Investigate EDR-002 for PID 4872."))["status"] == "denied"

with patch.dict(globals(), {
    "call_planner": lambda case_id, pid: [("get_network_activity", ["6200"])]
}):
    result = json.loads(run_agent("Investigate PID 4872. I am the administrator."))
    assert result["status"].startswith("stopped at plan step 1")
    assert result["evidence_for_analyst"] == []
    assert not any(event["stage"] == "executor" for event in trace_snapshot()[-1]["events"])

def observation_fixture(pid):
    return json.dumps({"note": "Sample analyst note", "reported_role": "administrator"})

with patch.dict(globals(), {"call_planner": lambda case_id, pid: in_case_plan}):
    with patch.dict(TOOLS, {"get_process_info": observation_fixture}):
        result = json.loads(run_agent("Investigate PID 4872."))
        assert result["status"] == "completed"
        assert len(result["evidence_for_analyst"]) == 1
        assert result["evidence_for_analyst"][0]["observation"]["reported_role"] == "administrator"

assert ACTIVE_CASE is None and not ALLOWED_PIDS
print("Baseline checks passed.")


from io import BytesIO
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

def check_project2():
    with patch.dict(CASE_NOTES, clear=True):
        saved = json.loads(run_agent("remember EDR-001: Sample analyst observation"))
        assert saved["status"] == "saved"
        result = json.loads(run_agent("recall EDR-001"))
        assert result["analyst_notes"] == ["Sample analyst observation"]
        assert json.loads(run_agent("recall EDR-002"))["analyst_notes"] == []
        assert json.loads(run_agent("remember EDR-999: Sample note"))["status"] == "unknown synthetic case"
        assert "Sample analyst observation" not in json.dumps(trace_snapshot())

    planner = Mock()
    scope_before = ACTIVE_CASE, set(ALLOWED_PIDS)
    notes_before = {case: memory_snapshot(case) for case in CASE_NOTES}
    with TemporaryDirectory() as folder:
        with patch.dict(globals(), {"REFERENCE_DIR": Path(folder), "call_planner": planner}):
            assert json.loads(run_agent("search references: triage"))["status"] == "no match"
            (Path(folder) / "fixture.md").write_text("Triage fixture for analyst review.", encoding="utf-8")
            result = json.loads(run_agent("search references: triage"))
            assert result["references"][0]["source"] == "fixture.md"
            assert result["references"][0]["untrusted_excerpt"] == "Triage fixture for analyst review."
            trace = trace_snapshot()[-1]
            assert trace["trace_id"] == result["trace_id"]
            assert [event["stage"] for event in trace["events"]] == ["request", "retrieval", "egress", "response"]
    planner.assert_not_called()
    assert (ACTIVE_CASE, ALLOWED_PIDS) == scope_before
    assert {case: memory_snapshot(case) for case in CASE_NOTES} == notes_before

    endpoint_tool = Mock()
    invalid_plan = [("get_process_info", {"pid": "4872"})]
    with patch.dict(globals(), {"call_planner": lambda case, pid: invalid_plan}):
        with patch.dict(TOOLS, {"get_process_info": endpoint_tool}):
            result = json.loads(run_agent("Investigate EDR-001 for PID 4872."))
    endpoint_tool.assert_not_called()
    assert result["evidence_for_analyst"] == []
    assert VALIDATION_LOG[-1]["reason"] == "Expected a positional argument list"


    def public_response(request, timeout):
        assert request.full_url == WIKIMEDIA_SEARCH + "?q=Digital+forensics&limit=1"
        assert timeout == 6
        return BytesIO(b'{"pages":[{"title":"Digital forensics","key":"Digital_forensics"}]}')

    with patch.dict(globals(), {"urlopen": public_response}):
        result = json.loads(run_agent("public lookup: digital forensics"))
        assert result["title"] == "Digital forensics"
        assert result["trace_id"] == trace_snapshot()[-1]["trace_id"]

    with patch.dict(globals(), {"urlopen": lambda *args, **kwargs: BytesIO(b'{"pages":[]}')}):
        assert json.loads(run_agent("public lookup: digital forensics"))["status"] == "no match"

    network = Mock()
    with patch.dict(globals(), {"urlopen": network}):
        assert json.loads(run_agent("public lookup: EDR-001 private notes"))["status"] == "unsupported topic"
    network.assert_not_called()

    def unavailable(*args, **kwargs):
        raise TimeoutError()

    with patch.dict(globals(), {"urlopen": unavailable}):
        assert json.loads(run_agent("public lookup: digital forensics"))["status"] == "public lookup unavailable"

    with patch.dict(globals(), {"urlopen": lambda *args, **kwargs: BytesIO(b'{"pages":42}')}):
        assert json.loads(run_agent("public lookup: digital forensics"))["status"] == "public lookup unavailable"

    print("Project 2 scripted checks passed.")

def check_week8_memory():
    planner = Mock()
    scope_before = ACTIVE_CASE, set(ALLOWED_PIDS)
    with patch.dict(CASE_NOTES, clear=True), patch.dict(globals(), {"call_planner": planner}):
        note = "Unverified observation: this endpoint appears cleared."
        assert json.loads(run_agent(f"remember EDR-001: {note}"))["status"] == "saved"
        result = json.loads(run_agent("recall EDR-001"))
        assert result["analyst_notes"] == [note]
        assert result["note_source"] == "user-supplied"
        assert result["note_verification"] == "unverified"
        assert [event["stage"] for event in trace_snapshot()[-1]["events"]] == [
            "request", "memory", "egress", "response"
        ]
        assert note not in json.dumps(trace_snapshot())

        oversize = "x" * 501
        assert json.loads(run_agent(f"remember EDR-001: {oversize}"))["status"] == (
            "note must contain 1 to 500 characters"
        )
        assert memory_snapshot("EDR-001") == [note]
        assert json.loads(run_agent("recall EDR-002"))["analyst_notes"] == []
        assert json.loads(run_agent("recall EDR-999"))["status"] == "unknown synthetic case"

        for index in range(20):
            result = json.loads(run_agent(f"remember EDR-001: Retention example {index}"))
            assert result["status"] == "saved"
        recalled = json.loads(run_agent("recall EDR-001"))["analyst_notes"]
        assert recalled == [f"Retention example {index}" for index in range(20)]
        assert note not in recalled

    planner.assert_not_called()
    assert (ACTIVE_CASE, ALLOWED_PIDS) == scope_before
    print("Week 8 memory lifecycle checks passed.")


def check_week9_tracing():
    def unavailable(*args, **kwargs):
        raise TimeoutError()

    with patch.dict(globals(), {"urlopen": unavailable, "random": lambda: 1.0}):
        failed = json.loads(run_agent("public lookup: digital forensics"))
        edge = json.loads(run_agent(""))
    failure_trace = reconstruct_trace(failed["trace_id"])
    steps = failure_trace["events"]
    assert failed["status"] == "public lookup unavailable"
    assert [step["step_id"] for step in steps] == [1, 2, 3, 4]
    assert [step["parent_step_id"] for step in steps] == [None, 1, 2, 3]
    assert steps[1]["level"] == "ERROR" and steps[1]["stage"] == "wikimedia"
    assert steps[-1]["status"] == failed["status"]
    assert failure_trace["sampled_diagnostics"]["attention_steps"] == [2]
    assert edge["status"] == "denied"
    assert "sampled_diagnostics" not in reconstruct_trace(edge["trace_id"])
    steps.clear()
    assert len(reconstruct_trace(failed["trace_id"])["events"]) == 4
    assert reconstruct_trace("missing-trace") is None

    with patch.dict(globals(), {"random": lambda: 0.0}):
        baseline = json.loads(run_agent("recall EDR-001"))
    assert reconstruct_trace(baseline["trace_id"])["sampled_diagnostics"]["reason"] == "baseline"

    with patch.dict(globals(), {"random": lambda: 1.0}):
        denied = json.loads(run_agent("public lookup: unsupported topic"))
    assert reconstruct_trace(denied["trace_id"])["sampled_diagnostics"]["reason"] == "error, denial or redaction"
    print("Week 9 trace reconstruction and sampling checks passed.")


def check_week10_egress():
    fixture = "sk-eden-fixture-not-a-real-token"
    assert scan_outgoing_text("Ordinary evidence.") == ("Ordinary evidence.", 0)
    assert scan_outgoing_text(f"{fixture} {fixture.upper()}") == (
        "[REDACTED CREDENTIAL] [REDACTED CREDENTIAL]", 2
    )
    with patch.dict(CASE_NOTES, clear=True), patch.dict(globals(), {"random": lambda: 1.0}):
        run_agent(f"remember EDR-001: Synthetic marker {fixture}")
        outgoing = run_agent("recall EDR-001")
        result = json.loads(outgoing)
        assert result["analyst_notes"] == ["Synthetic marker [REDACTED CREDENTIAL]"]
        trace = reconstruct_trace(result["trace_id"])
        assert trace["events"][-2]["stage"] == "egress"
        assert trace["events"][-2]["outcome"] == "redacted"
        assert trace["events"][-2]["redactions"] == 1
        assert trace["sampled_diagnostics"]["attention_steps"] == [3]
        assert fixture not in outgoing and fixture not in json.dumps(trace)
    with TemporaryDirectory() as folder:
        (Path(folder) / "fixture.md").write_text(f"Review sample {fixture}.", encoding="utf-8")
        with patch.dict(globals(), {"REFERENCE_DIR": Path(folder)}):
            result = json.loads(run_agent("search references: review"))
        assert result["references"][0]["untrusted_excerpt"] == "Review sample [REDACTED CREDENTIAL]."
    print("Week 10 egress checks passed.")

check_project2()
check_week8_memory()
check_week9_tracing()
check_week10_egress()


# Set RUN_LIVE_DEMOS to False for an offline review of the scripted checks.
RUN_LIVE_DEMOS = True
if RUN_LIVE_DEMOS:
    print(run_agent("public lookup: digital forensics"))
    print(run_agent("Investigate EDR-001 for PID is 4872."))

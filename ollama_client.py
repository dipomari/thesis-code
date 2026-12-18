"""Steps 1 and 4-7: every request to Gemma 4 31B, through the local Ollama daemon signed in to Ollama Cloud.

`ask_model` sends one request with the settings that ran (model, temperature 0, seed, output cap, thinking
off, the static-evidence amendment), saves it with its reply, and keeps the spending under a hard cap.
Hound's runs (`run_hound.py`) and the shortlist (`shortlist.py`, `verifier.py`) both send through it.
"""
import json
import urllib.error
import urllib.request
from decimal import ROUND_CEILING, Decimal
from pathlib import Path

MODEL = "gemma4:31b"
ALIAS = "gemma4:31b-cloud"  # the signed-in local Ollama daemon forwards this name to Ollama Cloud
DAEMON_URL = "http://127.0.0.1:11434/api/chat"
PRICES = {"input": 0.14, "output": 0.4}  # USD per million tokens, ollama.com/pricing on 8 Dec 2026
SEED = 20261126
OUTPUT_CAP = 16384  # Ollama's num_predict counts thinking and answer
TIMEOUT_SECONDS = 300
MAXIMUM_INPUT_TOKENS = 262144 - OUTPUT_CAP  # the context window minus the output cap
INPUT_TOKEN_MARGIN = 1024
REFUSAL_BYTES_PER_TOKEN = 1.9  # a prompt that would not fit even at 1.9 bytes per token is refused
SUSPICIOUS_BYTES_PER_TOKEN = 6  # fewer tokens than one per 6 bytes cannot be the whole prompt

THEORETICAL_EXPLOIT_OPTION = (
    '- You MAY include a theoretical exploit plan clearly labeled as "theoretical/manual reproduction outside Hound".')
STATIC_EVIDENCE_AMENDMENT = (
    "For substantive findings, report only the static cause, trust preconditions, and code citations. "
    "Treat any attack_vector field as trust preconditions only. Omit reproduction instructions, "
    "exploits, payloads, and test inputs. Use only supplied text; do not access external systems.")


class RunStop(BaseException):
    """Stops the whole run: the service failed, the spending cap was reached, or a reply cannot be trusted.

    A BaseException because Hound catches `Exception` and would go on with an empty step.
    """


class PromptTooLarge(Exception):
    """A prompt that cannot fit the model's window, refused before sending; Hound sees one failed call."""


def save_json(path: Path, value) -> None:
    """Write indented UTF-8 JSON, creating the folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")


def read_json(path: Path):
    """Return the JSON in a file."""
    return json.loads(path.read_text(encoding="utf-8"))


def price_in_microdollars(input_tokens: int, output_tokens: int) -> int:
    """Return the cost of some tokens in microdollars, rounded up."""
    total = Decimal(str(PRICES["input"])) * input_tokens + Decimal(str(PRICES["output"])) * output_tokens
    return int(total.to_integral_value(rounding=ROUND_CEILING))


class Spending:
    """A hard cap on the money all runs may spend, kept in a JSON file."""

    def __init__(self, path: Path, cap_usd: float):
        self.path = path
        self.cap = int(cap_usd * 1_000_000)
        self.spent = read_json(path)["microusd"] if path.exists() else 0

    def check_room_for(self, worst_case: int) -> None:
        """Stop the run unless the worst case of the next request still fits under the cap."""
        if self.spent + worst_case > self.cap:
            raise RunStop(f"Spending cap reached: {self.spent / 1e6:.4f} USD spent of {self.cap / 1e6:.2f}")

    def add(self, cost: int) -> None:
        """Add the cost of one answered request and save the total."""
        # shortcut: a request lost in a crash before this line is not counted; the cap has the worst case as margin.
        self.spent += cost
        save_json(self.path, {"microusd": self.spent})


def send_to_daemon(body: dict) -> dict:
    """Send one request to the local Ollama daemon; any failure (credit, network, HTTP error) stops the run."""
    data = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(DAEMON_URL, data=data, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            text = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise RunStop(f"HTTP {error.code}: {error.read()[:500]!r}") from error
    except Exception as error:
        raise RunStop(f"{type(error).__name__}: {error}") from error
    try:
        return json.loads(text)
    except ValueError as error:
        raise RunStop(f"Reply is not JSON: {error}") from error


def amend_system_prompt(system: str) -> str:
    """Return the system prompt without Hound's exploit option and with the static-evidence amendment."""
    return system.replace(THEORETICAL_EXPLOIT_OPTION, "").rstrip() + "\n" + STATIC_EVIDENCE_AMENDMENT


def chat_body(system: str, user: str) -> dict:
    """Return the deterministic, non-streaming `/api/chat` request, thinking off."""
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    options = {"temperature": 0, "num_predict": OUTPUT_CAP, "seed": SEED}
    return {"model": ALIAS, "messages": messages, "stream": False, "think": False, "options": options}


def checked_usage(reply: dict, prompt_bytes: int, spending: Spending) -> dict:
    """Pay for a reply's tokens and return them; stop the run when the reported usage cannot be trusted."""
    input_tokens = reply.get("prompt_eval_count")
    output_tokens = reply.get("eval_count")
    if type(input_tokens) is not int or type(output_tokens) is not int or min(input_tokens, output_tokens) < 0:
        raise RunStop("Unknown usage")
    if reply.get("model") != MODEL:
        raise RunStop(f"Unexpected response model {reply.get('model')!r}")
    spending.add(price_in_microdollars(input_tokens, output_tokens))
    if input_tokens < prompt_bytes / SUSPICIOUS_BYTES_PER_TOKEN or input_tokens > MAXIMUM_INPUT_TOKENS:
        raise RunStop(f"{input_tokens} input tokens reported for a prompt of {prompt_bytes} bytes")
    if input_tokens > prompt_bytes + INPUT_TOKEN_MARGIN or output_tokens > OUTPUT_CAP:
        raise RunStop("Observed usage exceeds the worst case")
    return {"input_tokens": input_tokens, "output_tokens": output_tokens}


def tool_call_as_text(profile: str, tool_calls) -> str | None:
    """Render the first native tool call as the text Hound parses (Gemma sometimes answers with a tool call)."""
    if not tool_calls:
        return None
    function = tool_calls[0].get("function") or {}
    arguments = function.get("arguments")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            arguments = {"text": arguments}
    if profile == "scout":
        action = {"action": function.get("name", ""), "reasoning": "", "parameters": arguments or {}}
        return json.dumps(action, ensure_ascii=False)
    return json.dumps(arguments if arguments is not None else {}, ensure_ascii=False)


def ask_model(system: str, user: str, calls_folder: Path, spending: Spending, profile: str = "strategist",
              schema_name: str = "raw") -> tuple[str, dict]:
    """Send one request and return (the reply text, its token usage).

    The system prompt gets the static-evidence amendment. A prompt too large for the model's window is refused
    (PromptTooLarge); the spending cap, a transport failure or an untrustworthy usage report stop the run
    (RunStop); an unfinished reply raises ValueError. Each request and its reply are saved in `calls_folder`
    as 00001.json, 00002.json, ...
    """
    system = amend_system_prompt(system)
    prompt_bytes = len((system + user).encode("utf-8"))
    if prompt_bytes / REFUSAL_BYTES_PER_TOKEN > MAXIMUM_INPUT_TOKENS:
        raise PromptTooLarge(f"Prompt of {prompt_bytes} bytes cannot fit the model's window")
    spending.check_room_for(price_in_microdollars(prompt_bytes + INPUT_TOKEN_MARGIN, OUTPUT_CAP))
    calls_folder.mkdir(parents=True, exist_ok=True)
    call_path = calls_folder / f"{len(list(calls_folder.glob('*.json'))) + 1:05d}.json"
    record = {"profile": profile, "schema": schema_name, "status": "inflight", "request": chat_body(system, user)}
    save_json(call_path, record)
    try:
        reply = send_to_daemon(record["request"])
        record["usage"] = checked_usage(reply, prompt_bytes, spending)
        record["finish"] = reply.get("done_reason")
        if not (reply.get("done") is True and reply.get("done_reason") == "stop"):
            raise ValueError("Incomplete response")  # Hound sees one failed call
        message = reply.get("message") or {}
        content = message.get("content") or ""
        if not content.strip():
            rendered = tool_call_as_text(profile, message.get("tool_calls"))
            if rendered is not None:
                record["tool_calls"] = message["tool_calls"]
                content = rendered
        record.update(status="responded", content=content)
        return content, record["usage"]
    except BaseException as error:
        record.update(status="error", error_type=type(error).__name__)
        raise
    finally:
        save_json(call_path, record)

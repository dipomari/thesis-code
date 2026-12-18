"""Step 5: the precision verifier (version 1) on the shortlist condition's confirmed hypotheses.

One request per confirmed hypothesis, in the shortlist's rank order, with the hypothesis as the finalizer saw
it and the whole file it is about; the verdict is "keep" or "reject". A failed request or an unreadable reply
keeps the hypothesis.

    PYTHONHASHSEED=0 python -s -P verifier.py --results results/cwebench_shortlist --cases-root cases
"""
import argparse
import functools
import sys
from pathlib import Path

KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
from ollama_client import PromptTooLarge, RunStop, Spending, ask_model, read_json, save_json  # noqa: E402
from run_hound import json_reply  # noqa: E402
from shortlist import confirmed_in_rank_order, read_source  # noqa: E402

SYSTEM = ("You are a skeptical application-security triager. Automated reviewers produce many findings that do not "
          "survive real triage. You receive one finding that an earlier reviewer marked as confirmed, and the complete "
          "source file it is about. Decide whether it is a real, exploitable security vulnerability in this code. "
          "Answer only with one JSON object.")
TASK = """
=== YOUR TASK ===
Reject the finding (verdict "reject") if any of these holds:
1. The code the finding describes is not in the file, or does not behave as the finding says.
2. No value that an external attacker can control reaches the dangerous operation. Count as attacker-controlled: HTTP request data, uploaded files and their names, archive entries, URLs or paths from requests, messages from other systems, and parameters of public or handler methods that plausibly receive such data unless the file shows they are trusted. Do not count values set only by administrators, build or deployment configuration, environment variables, or trusted developers.
3. The value is adequately validated, normalized, escaped or encoded before the dangerous operation.
4. The finding is speculative: it depends on a hypothetical bypass of a library, on misuse by code that is not shown and not implied, or on conditions the code does not support; or it is a robustness or code-quality issue rather than a security vulnerability.
Otherwise answer "keep".

Respond with exactly this JSON:
{"attacker_input": "<where the attacker-controlled value enters, or none>", "dangerous_operation": "<the sink>", "defenses": "<validation or escaping seen on the path, or none>", "verdict": "keep or reject", "reason": "<one sentence>"}
"""


def verifier_prompt(hypothesis: dict, text: str) -> str:
    """Return the verifier's user prompt: the finding as the finalizer saw it, the whole file, the task."""
    return (f"=== FINDING ===\nTitle: {hypothesis['title']}\nDescription: {hypothesis['details']}\n\n"
            f"=== SOURCE FILE: {hypothesis['file']} ===\n{text}\n{TASK}")


def verdict_of(reply: str) -> str:
    """Return "reject" only when the reply's JSON says so; anything else, unreadable included, is "keep"."""
    try:
        data = json_reply(reply)
    except ValueError:
        return "keep"
    if isinstance(data, dict) and str(data.get("verdict", "")).strip().lower() == "reject":
        return "reject"
    return "keep"


def verify_case(record: dict, snapshot: Path, ask) -> list[str]:
    """Return one verdict per confirmed hypothesis of a shortlist record, in rank order.

    `ask(system, user, profile=...)` sends one request and returns (reply text, usage), as run_hound.ask_model.
    """
    verdicts = []
    for hypothesis in confirmed_in_rank_order(record):
        user = verifier_prompt(hypothesis, read_source(snapshot / hypothesis["file"]))
        try:
            reply, _ = ask(SYSTEM, user, profile="finalize")
        except (PromptTooLarge, ValueError):
            verdicts.append("keep")
            continue
        verdicts.append(verdict_of(reply))
    return verdicts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--results", type=Path, required=True, help="a folder of shortlist.py records")
    parser.add_argument("--cases-root", type=Path, default=Path("cases"), help="where the snapshots are kept")
    parser.add_argument("--max-usd", type=float, default=10.0, help="hard cap on total spending (default 10)")
    arguments = parser.parse_args()
    spending = Spending(arguments.results / "verifier_spending.json", arguments.max_usd)
    verdicts_path = arguments.results / "verifier.json"
    verdicts = read_json(verdicts_path) if verdicts_path.exists() else {}
    for record_path in sorted(arguments.results.glob("c*.json")):
        record = read_json(record_path)
        if record["case_id"] in verdicts:
            continue
        snapshot = arguments.cases_root / record["case_id"] / "snapshot"
        ask = functools.partial(ask_model, calls_folder=arguments.results / "verifier_calls" / record["case_id"],
                                spending=spending)
        try:
            verdicts[record["case_id"]] = verify_case(record, snapshot, ask)
        except RunStop as stop:
            raise SystemExit(f"Stopped: {stop}") from stop
        save_json(verdicts_path, verdicts)
        case_verdicts = verdicts[record["case_id"]]
        print(f"{record['case_id']}: {case_verdicts.count('keep')} kept of {len(case_verdicts)}")


if __name__ == "__main__":
    main()

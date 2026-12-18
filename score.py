"""Steps 1 and 4 to 7: the automatic method-level matcher, detection with a cap of three confirmed
hypotheses, off-target findings and the exact one-sided McNemar test, computed from data/outputs.

    python score.py CONDITION OTHER [--file-level] [--filtered]

compares two conditions case by case over the cases both ran, for example
`python score.py new_shortlist new_reference`. A condition may also be the outputs file of a new run,
for example `results/reduced/navigation_outputs.json` or `results/new_shortlist/outputs.json`.
`--filtered` keeps only the shortlist hypotheses that the step 5 verifier kept. The matcher follows the
frozen study's rules: a hypothesis names a fixed method
when its text names the fix file's class and the method as `m(`, `Class.m`, `Class#m` or `File.java:m`.
"""
import argparse
import json
import math
import re
from fractions import Fraction
from pathlib import Path, PurePosixPath

DATA = Path(__file__).resolve().parent / "data"
CAP = 3
TEXT_FIELDS = ("title", "description", "details", "reasoning")


def read_json(relative: str):
    """Return the JSON of a file under data/."""
    return json.loads((DATA / relative).read_text(encoding="utf-8"))


def is_rerun_file(condition: str) -> bool:
    """Tell whether a condition is the outputs file of a new run (run_hound.py or shortlist.py), not a name in
    data/outputs."""
    return condition.endswith(".json")


def labels_for(condition: str) -> dict:
    """Return the labels of the cases a condition ran on: CWE-Bench-Java or the new cases of step 4."""
    cwebench_labels = read_json("cwebench_labels.json")
    if condition.startswith("cwebench_"):
        return cwebench_labels
    if is_rerun_file(condition):
        case_ids = json.loads(Path(condition).read_text(encoding="utf-8"))
        if all(case_id in cwebench_labels for case_id in case_ids):
            return cwebench_labels
    return read_json("new_labels.json")


def outputs(condition: str, filtered: bool = False) -> dict:
    """Return {case_id: confirmed hypotheses in rank order}; filtered keeps those the verifier kept. A new
    run's verifier.py verdicts sit next to its outputs file."""
    if is_rerun_file(condition):
        by_case = json.loads(Path(condition).read_text(encoding="utf-8"))
        verdicts_path = Path(condition).parent / "verifier.json"
    else:
        by_case = read_json(f"outputs/{condition}.json")
        verdicts_path = DATA / "outputs" / f"{condition}_verifier.json"
    if not filtered:
        return by_case
    verdicts = json.loads(verdicts_path.read_text(encoding="utf-8"))
    kept_by_case = {}
    for case_id, hypotheses in by_case.items():
        kept = []
        for hypothesis, verdict in zip(hypotheses, verdicts[case_id], strict=True):
            if verdict == "keep":
                kept.append(hypothesis)
        kept_by_case[case_id] = kept
    return kept_by_case


# ---- the matcher -------------------------------------------------------------------------------

def whole_word(name: str) -> str:
    """Return a regular expression for `name` with no letter, digit or underscore right before or after it."""
    return rf"(?<!\w){re.escape(name)}(?!\w)"


def file_class(location: dict) -> str:
    """Return the top-level class a fix file is named after: its file name without `.java`."""
    return PurePosixPath(location["file"]).stem


def names_fix_file(text: str, location: dict) -> bool:
    """Tell whether a text names a fix file by its top-level class (whole word, case-sensitive)."""
    return re.search(whole_word(file_class(location)), text) is not None


def names_fix_method(text: str, location: dict) -> bool:
    """Tell whether a text names a fix file and its fixed method; a fix outside any method needs only the file."""
    if not names_fix_file(text, location):
        return False
    method = location["method"]
    if not method:
        return True
    patterns = [rf"(?<!\w){re.escape(method)}\(", whole_word(f"{PurePosixPath(location['file']).name}:{method}")]
    for class_name in (file_class(location), location["class"]):
        if class_name:
            patterns.append(whole_word(f"{class_name}.{method}"))
            patterns.append(whole_word(f"{class_name}#{method}"))
    for pattern in patterns:
        if re.search(pattern, text):
            return True
    return False


def matchable_locations(label: dict) -> list[dict]:
    """Return the fix locations as the matcher scores them.

    When the fix added every fixed method, none of them exists in the vulnerable code, so naming a fix
    file's class is enough, as for a fix outside any method.
    """
    locations = list(label["fix_locations"])
    method_locations = [location for location in locations if location["method"]]
    added = set()
    for entry in label["added_methods"]:
        added.add((entry["file"], entry["method"]))
    if not method_locations:
        return locations
    for location in method_locations:
        if (location["file"], location["method"]) not in added:
            return locations
    for fix_file in sorted({location["file"] for location in locations}):
        locations.append({"file": fix_file, "class": PurePosixPath(fix_file).stem, "method": ""})
    return locations


def hypothesis_text(hypothesis: dict) -> str:
    """Return the written text of a hypothesis: title, description, details and reasoning, one per line."""
    parts = []
    for field in TEXT_FIELDS:
        if hypothesis.get(field):
            parts.append(hypothesis[field])
    return "\n".join(parts)


def match(hypothesis: dict, locations: list[dict]) -> dict:
    """Return whether a hypothesis names any fix file ("file") and any fixed method ("method")."""
    text = hypothesis_text(hypothesis)
    names_file = False
    names_method = False
    for location in locations:
        names_file = names_file or names_fix_file(text, location)
        names_method = names_method or names_fix_method(text, location)
    return {"file": names_file, "method": names_method}


# ---- detection and the paired test -------------------------------------------------------------

def detection(hypotheses: list[dict], label: dict, cap: int | None = CAP) -> dict:
    """Return method- and file-level detection among the first `cap` confirmed hypotheses (all, with None),
    the number confirmed and how many of them name no fix file (off-target)."""
    locations = matchable_locations(label)
    matches = [match(hypothesis, locations) for hypothesis in hypotheses]
    counted = matches if cap is None else matches[:cap]
    off_target = 0
    for found in matches:
        if not found["file"]:
            off_target += 1
    return {"method": any(found["method"] for found in counted), "file": any(found["file"] for found in counted),
            "confirmed": len(hypotheses), "off_target": off_target}


def detections(condition: str, cap: int | None = CAP, filtered: bool = False) -> dict:
    """Return {case_id: detection} for every case a condition ran."""
    labels = labels_for(condition)
    found = {}
    for case_id, hypotheses in outputs(condition, filtered).items():
        found[case_id] = detection(hypotheses, labels[case_id], cap)
    return found


def exact_mcnemar_one_sided(wins: int, losses: int) -> float:
    """Return P(X >= wins) for X ~ Binomial(wins + losses, 1/2): the first condition better than the second."""
    discordant = wins + losses
    if discordant == 0:
        return 1.0
    at_least_wins = 0
    for count in range(wins, discordant + 1):
        at_least_wins += math.comb(discordant, count)
    return float(Fraction(at_least_wins, 2 ** discordant))


def compare(first: dict, second: dict) -> dict:
    """Return the paired counts of two {case_id: detected} maps over the cases both have, and the p-value."""
    shared = sorted(set(first) & set(second))
    wins = 0
    losses = 0
    for case_id in shared:
        if first[case_id] and not second[case_id]:
            wins += 1
        if second[case_id] and not first[case_id]:
            losses += 1
    return {"cases": len(shared), "first": sum(1 for case_id in shared if first[case_id]),
            "second": sum(1 for case_id in shared if second[case_id]), "wins": wins, "losses": losses,
            "p": exact_mcnemar_one_sided(wins, losses)}


def detected(found: dict, level: str = "method") -> dict:
    """Return {case_id: detected at a level ("method" or "file")} from a {case_id: detection} map."""
    return {case_id: detection_of_case[level] for case_id, detection_of_case in found.items()}


def off_target_per_case(found: dict) -> float:
    """Return the mean number of confirmed hypotheses per case that name no fix file."""
    return sum(detection_of_case["off_target"] for detection_of_case in found.values()) / len(found)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("condition")
    parser.add_argument("other")
    parser.add_argument("--file-level", action="store_true", help="count a fix file instead of a fixed method")
    parser.add_argument("--filtered", action="store_true", help="the first condition after the step 5 verifier")
    options = parser.parse_args()
    level = "file" if options.file_level else "method"
    first = detections(options.condition, filtered=options.filtered)
    second = detections(options.other)
    result = compare(detected(first, level), detected(second, level))
    result["off_target_per_case"] = {"first": round(off_target_per_case(first), 2),
                                     "second": round(off_target_per_case(second), 2)}
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()

"""The pilot and steps 1 and 4 to 7: recompute from data/ every number the thesis reports and compare it with
data/expected_numbers.json, which gives each number with the table or sentence it comes from.

    python check_numbers.py

Prints `OK|FAIL|SKIP <label> <name>: expected X, got Y` per number and exits with 1 on any FAIL. A number
the shipped data cannot give (costs from spending ledgers, development runs) is a SKIP with its reason.
A decimal is compared at the precision the thesis prints it with.
"""
import collections
import datetime
import itertools
import random
import statistics
import sys
from pathlib import Path

KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
import blind_reading  # noqa: E402
import score  # noqa: E402
from score import read_json  # noqa: E402

CONTEXT_MODELS = {"gpt-oss:20b": "GPT-OSS", "gemma4:31b": "Gemma", "deepseek-v4.1-flash": "DeepSeek"}
STEP1_REFERENCE = "cwebench_reference_reduced"
STEP1_NAVIGATION = "cwebench_navigation"
# The cases of the four step 1 packets where the author's verdict differed from the judges', by CVE, and the
# two that the coarse criterion takes as the author read them (the fine criterion takes the other two).
SIZE_THIRDS = ("smallest third", "middle third", "largest third")
DISPUTED_CASES = {"CVE-2023-37460": "plexus-archiver", "CVE-2019-10076": "JSPWiki",
                  "CVE-2020-2261": "perfecto-plugin", "CVE-2018-11762": "Tika"}
COARSE_BY_AUTHOR = ("plexus-archiver", "JSPWiki")
BOOTSTRAP_SEED = 20261208
BOOTSTRAP_REPETITIONS = 10_000


def put_comparison(numbers: dict, name: str, result: dict) -> None:
    """Store a paired comparison's pairs, both detections, wins, losses and p under one name."""
    numbers[f"{name} pairs"] = result["cases"]
    numbers[f"{name} condition"] = result["first"]
    numbers[f"{name} other"] = result["second"]
    numbers[f"{name} wins"] = result["wins"]
    numbers[f"{name} losses"] = result["losses"]
    numbers[f"{name} both"] = result["first"] - result["wins"]
    numbers[f"{name} neither"] = result["cases"] - result["first"] - result["losses"]
    numbers[f"{name} p"] = result["p"]


def method_comparison(condition: str, other: str, level: str = "method", filtered: bool = False) -> dict:
    """Return the matcher's paired comparison of two conditions (cap of three confirmed hypotheses)."""
    first = score.detected(score.detections(condition, filtered=filtered), level)
    second = score.detected(score.detections(other), level)
    return score.compare(first, second)


def off_target(condition: str, filtered: bool = False, cases: set | None = None) -> float:
    """Return the off-target hypotheses per case of a condition, over all its cases or the given ones."""
    found = score.detections(condition, filtered=filtered)
    if cases is not None:
        found = {case_id: found[case_id] for case_id in found if case_id in cases}
    return score.off_target_per_case(found)


# ---- the pilot on generated projects ---------------------------------------------------------

def context_runs() -> list[dict]:
    """Return the 192 assigned runs of the context experiment: model, arm, project, version, observation."""
    project_and_version = {}
    for project, entry in read_json("preliminary/cohort_private_key.json").items():
        for version, snapshot in entry["versions"].items():
            project_and_version[snapshot] = (project, version)
    observations = read_json("preliminary/context_observations.json")
    runs = []
    for group in read_json("preliminary/context_assignments.json"):
        project, version = project_and_version[group["snapshot"]]
        for row in group["rows"]:
            runs.append({"row": row["id"], "model": group["model"], "arm": row["arm"], "project": project,
                         "version": version, "observation": observations.get(row["id"])})
    return runs


def context_numbers(numbers: dict) -> None:
    """Table tab:context-results and the counts of the context study that the text cites."""
    runs = context_runs()
    both_missed_projects = set()
    reference_confirmed = []
    for model, name in CONTEXT_MODELS.items():
        by_project = collections.defaultdict(dict)
        for run in runs:
            if run["model"] == model and run["version"] == "original_issue":
                by_project[run["project"]][run["arm"]] = run["observation"]
        pairs = collections.Counter()
        confirmed = collections.Counter()
        for project, by_arm in by_project.items():
            for arm, observation in by_arm.items():
                confirmed[arm] += bool(observation and observation["confirmed"])
            reference = by_arm.get("original")
            extra = by_arm.get("endpoints")
            if reference and extra and reference["state"] == "complete" and extra["state"] == "complete":
                pairs[(reference["confirmed"], extra["confirmed"])] += 1
                if not reference["confirmed"] and not extra["confirmed"]:
                    both_missed_projects.add(project)
        numbers[f"context {name} evaluable pairs"] = sum(pairs.values())
        numbers[f"context {name} both"] = pairs[(True, True)]
        numbers[f"context {name} extra only"] = pairs[(False, True)]
        numbers[f"context {name} reference only"] = pairs[(True, False)]
        numbers[f"context {name} neither"] = pairs[(False, False)]
        numbers[f"context {name} confirmed reference"] = confirmed["original"]
        numbers[f"context {name} confirmed extra"] = confirmed["endpoints"]
        reference_confirmed.append(confirmed["original"])
    numbers["context both missed pairs"] = sum(numbers[f"context {name} neither"] for name in CONTEXT_MODELS.values())
    numbers["context both missed projects"] = len(both_missed_projects)
    numbers["context reference confirmed lowest"] = min(reference_confirmed)
    numbers["context reference confirmed highest"] = max(reference_confirmed)
    context_run_numbers(numbers, runs)
    context_delivery_numbers(numbers, runs)


def context_run_numbers(numbers: dict, runs: list[dict]) -> None:
    """Runs assigned and completed, fixed-version controls, extra findings, cost and duration."""
    numbers["context runs assigned"] = len(runs)
    numbers["context runs completed"] = 0
    numbers["context complete runs on fixed versions"] = 0
    numbers["context fixed versions repeating the vulnerability"] = 0
    judgments = collections.Counter()
    for run in runs:
        observation = run["observation"]
        if observation is None:
            continue
        is_complete = observation["state"] == "complete"
        numbers["context runs completed"] += is_complete
        if run["version"] == "corrected":
            numbers["context complete runs on fixed versions"] += is_complete
            numbers["context fixed versions repeating the vulnerability"] += bool(observation.get("repeated_cause"))
        for extra in observation.get("extras", []):
            judgments[extra["judgment"]] += 1
    numbers["context extra findings"] = sum(judgments.values())
    numbers["context extra findings supported"] = judgments["supported"]
    numbers["context extra findings contradicted"] = judgments["contradicted"]
    numbers["context extra findings pending"] = judgments["pending"]
    terminal = read_json("preliminary/context_terminal.json")
    numbers["context cost USD"] = terminal["usage"]["total"]["microusd"] / 1e6
    finished_at = datetime.datetime.fromisoformat(terminal["at"]).timestamp()
    numbers["context minutes"] = (finished_at - terminal["usage"]["started"]) / 60


def context_delivery_numbers(numbers: dict, runs: list[dict]) -> None:
    """Where the extra code reached the model, the proposal diagnosis and the cohort's scope counts."""
    subgroup = read_json("preliminary/context_structural_subgroup.json")
    answered_calls = read_json("preliminary/context_extra_code_answered_calls.json")
    numbers["context extra code applicable runs"] = 0
    numbers["context extra code reached runs"] = 0
    numbers["context extra code reached on fixed versions"] = 0
    for name in CONTEXT_MODELS.values():
        numbers[f"context extra code reached {name}"] = 0
    for run in runs:
        if run["arm"] != "endpoints" or run["project"] not in subgroup["projects"]:
            continue
        numbers["context extra code applicable runs"] += 1
        if answered_calls[run["row"]]:
            numbers["context extra code reached runs"] += 1
            numbers[f"context extra code reached {CONTEXT_MODELS[run['model']]}"] += 1
            numbers["context extra code reached on fixed versions"] += run["version"] == "corrected"
    diagnosis = read_json("preliminary/proposal_diagnosis.json")
    numbers["proposal diagnosis runs"] = len(diagnosis)
    numbers["proposal diagnosis runs with all lines"] = sum(1 for run in diagnosis if run["requests_with_all_anchors"])
    scopes = collections.Counter()
    for project, entry in read_json("preliminary/cohort_private_key.json").items():
        in_subgroup = project in subgroup["projects"]
        scopes[(entry["reference"]["locality"], in_subgroup)] += 1
    numbers["cohort one module"] = scopes[("local", True)] + scopes[("local", False)]
    numbers["cohort several modules"] = scopes[("cross-file", True)] + scopes[("cross-file", False)]
    numbers["subgroup projects"] = len(subgroup["projects"])
    numbers["subgroup one module"] = scopes[("local", True)]
    numbers["several modules outside subgroup"] = scopes[("cross-file", False)]


def reasoning_rows(summary: dict, arm: str, version: str) -> list[dict]:
    """Return a reasoning study's runs of one condition on one version."""
    runs = []
    for row in summary["rows"].values():
        if row["arm"] == arm and row["version"] == version:
            runs.append(row)
    return runs


def reasoning_numbers(numbers: dict) -> None:
    """Tables tab:reasoning-dev1, -dev2, -pairs and -sensitivity, and the counts the reasoning study cites."""
    studies = {"GPT-OSS": ("reasoning_gptoss", "LMHC"), "Gemma": ("reasoning_gemma", "MHC")}
    for study, (prefix, arms) in studies.items():
        summary = read_json(f"preliminary/{prefix}_summary.json")
        for arm in arms:
            vulnerable = reasoning_rows(summary, arm, "original_issue")
            fixed = reasoning_rows(summary, arm, "corrected")
            usage = summary["usage"][arm]
            numbers[f"{study} {arm} complete"] = sum(1 for row in vulnerable if row["state"] == "complete")
            numbers[f"{study} {arm} confirmed"] = sum(row["confirmed"] for row in vulnerable)
            numbers[f"{study} {arm} calls"] = usage["calls"]
            numbers[f"{study} {arm} truncated"] = usage["truncated"]
            numbers[f"{study} {arm} output tokens"] = usage["output"]
            numbers[f"{study} {arm} extra vulnerable"] = sum(row.get("extra_confirmed", 0) for row in vulnerable)
            numbers[f"{study} {arm} extra fixed"] = sum(row.get("extra_confirmed", 0) for row in fixed)
        terminal = read_json(f"preliminary/{prefix}_terminal.json")
        numbers[f"{study} cost USD"] = terminal["usage"]["total"]["microusd"] / 1e6
    gptoss = read_json("preliminary/reasoning_gptoss_summary.json")
    high_effort = gptoss["usage"]["H"]
    numbers["GPT-OSS H truncated percent"] = round(100 * high_effort["truncated"] / high_effort["calls"])
    numbers["GPT-OSS M and C complete pairs"] = complete_pairs(gptoss, "M", "C")
    counts = read_json("preliminary/call_record_counts.json")
    numbers["GPT-OSS C failed runs"] = counts["gptoss_proposals_high_failed_runs"]
    numbers["GPT-OSS C failed runs ending on a proposal"] = (
        counts["gptoss_proposals_high_failed_runs_ending_on_incomplete_proposal"])
    gemma = read_json("preliminary/reasoning_gemma_summary.json")
    numbers["Gemma H output ratio"] = gemma["usage"]["H"]["output"] / gemma["usage"]["M"]["output"]
    numbers["Gemma C output ratio"] = gemma["usage"]["C"]["output"] / gemma["usage"]["M"]["output"]
    calls = counts["gemma_graph_calls"]
    bad_calls = counts["gemma_graph_calls_truncated_or_empty"]
    for usage in gemma["usage"].values():
        calls += usage["calls"]
        bad_calls += usage["truncated"] + usage["empty_with_tool_call"] + usage["empty_reasoning_only"]
    numbers["Gemma calls"] = calls
    numbers["Gemma calls truncated or empty"] = bad_calls
    numbers["Gemma missed by every condition, confirmed by DeepSeek"] = missed_by_gemma_found_by_deepseek(gemma)
    reasoning_pair_numbers(numbers, gemma)


def complete_pairs(summary: dict, first_arm: str, second_arm: str) -> int:
    """Return on how many projects both conditions have a complete run on the vulnerable version."""
    complete = collections.defaultdict(set)
    for arm in (first_arm, second_arm):
        for row in reasoning_rows(summary, arm, "original_issue"):
            if row["state"] == "complete":
                complete[arm].add(row["story"])
    return len(complete[first_arm] & complete[second_arm])


def missed_by_gemma_found_by_deepseek(gemma: dict) -> str:
    """Return the projects no Gemma reasoning condition confirmed and DeepSeek's reference did, as P numbers."""
    found_by_gemma = set()
    for row in gemma["rows"].values():
        if row["version"] == "original_issue" and row["confirmed"]:
            found_by_gemma.add(row["story"])
    found_by_deepseek = set()
    for run in context_runs():
        is_deepseek_reference = run["model"] == "deepseek-v4.1-flash" and run["arm"] == "original"
        if is_deepseek_reference and run["version"] == "original_issue" and run["observation"]["confirmed"]:
            found_by_deepseek.add(run["project"])
    projects = sorted(found_by_deepseek - found_by_gemma)
    return " ".join(project.replace("S", "P") for project in projects)


def reasoning_pair_numbers(numbers: dict, gemma: dict) -> None:
    """Tables tab:reasoning-pairs and tab:reasoning-sensitivity."""
    gate = gemma["gate"]
    numbers["pairs C vs M complete both"] = gate["both"]
    numbers["pairs C vs M complete first only"] = gate["C_only"]
    numbers["pairs C vs M complete second only"] = gate["M_only"]
    numbers["pairs C vs M complete neither"] = gate["neither"]
    numbers["pairs C vs M complete indeterminate"] = 16 - gate["complete_CM_pairs"]
    numbers["pairs C vs M complete pairs"] = gate["complete_CM_pairs"]
    secondary = gemma["secondary_pairs"]
    numbers["pairs C vs M recovered both"] = secondary.get("(True, True)", 0)
    numbers["pairs C vs M recovered first only"] = secondary.get("(True, False)", 0)
    numbers["pairs C vs M recovered second only"] = secondary.get("(False, True)", 0)
    numbers["pairs C vs M recovered neither"] = secondary.get("(False, False)", 0)
    numbers["pairs C vs M recovered indeterminate"] = secondary.get("indeterminado", 0)
    sensitivity = read_json("preliminary/sensitivity.json")
    high = sensitivity["DEV-2"]["lecturas"]["registrada"]["H_vs_M_estricta"]
    numbers["pairs H vs M complete both"] = high.get("ambos", 0)
    numbers["pairs H vs M complete first only"] = high.get("solo_H", 0)
    numbers["pairs H vs M complete second only"] = high.get("solo_M", 0)
    numbers["pairs H vs M complete neither"] = high.get("ninguno", 0)
    numbers["pairs H vs M complete indeterminate"] = high.get("indeterminado", 0)
    numbers["doubtful decisions Gemma"] = len(sensitivity["DEV-2"]["uno_a_uno"])
    numbers["doubtful decisions GPT-OSS"] = len(sensitivity["DEV-1"]["uno_a_uno"])
    for reading, name in (("registrada", "recorded"), ("estricta", "strict"), ("laxa", "lenient")):
        gemma_reading = sensitivity["DEV-2"]["lecturas"][reading]
        gptoss_reading = sensitivity["DEV-1"]["lecturas"][reading]
        for arm in "MHC":
            numbers[f"sensitivity {name} Gemma {arm}"] = gemma_reading["confirmadas"][arm]
            numbers[f"sensitivity {name} GPT-OSS {arm}"] = gptoss_reading["confirmadas"][arm]
        numbers[f"sensitivity {name} C only"] = gemma_reading["C_vs_M_estricta"].get("solo_C", 0)
        numbers[f"sensitivity {name} M only vs C"] = gemma_reading["C_vs_M_estricta"].get("solo_M", 0)
        numbers[f"sensitivity {name} H only"] = gemma_reading["H_vs_M_estricta"].get("solo_H", 0)
        numbers[f"sensitivity {name} M only vs H"] = gemma_reading["H_vs_M_estricta"].get("solo_M", 0)
        numbers[f"sensitivity {name} C advances"] = "yes" if gemma_reading["avanza_C"] else "no"


# ---- step 1: on-demand navigation ----------------------------------------------------------------

def step1_comparison(detected: dict, compared: list[str]) -> dict:
    """Return the paired test of navigation against the reference from {condition: detected cases}."""
    navigation = {case_id: case_id in detected[STEP1_NAVIGATION] for case_id in compared}
    reference = {case_id: case_id in detected[STEP1_REFERENCE] for case_id in compared}
    return score.compare(navigation, reference)


def step1_compared() -> list[str]:
    """Return the cases both step 1 conditions ran, in the study's fixed order."""
    reference = score.outputs(STEP1_REFERENCE)
    navigation = score.outputs(STEP1_NAVIGATION)
    compared = []
    for case in read_json("cwebench_cases.json"):
        if case["case_id"] in reference and case["case_id"] in navigation:
            compared.append(case["case_id"])
    return compared


def navigation_numbers(numbers: dict) -> None:
    """Tables tab:nav-paired, -disputes, -reading, -sensitivity, -results and -breakdown."""
    compared = step1_compared()
    final = blind_reading.step1_detections(blind_reading.step1_verdicts("final"))
    judges = blind_reading.step1_detections(blind_reading.step1_verdicts("judges"))
    numbers["step1 cases compared"] = len(compared)
    numbers["step1 cases not compared"] = len(read_json("cwebench_cases.json")) - len(compared)
    put_comparison(numbers, "step1 final", step1_comparison(final, compared))
    put_comparison(numbers, "step1 judges", step1_comparison(judges, compared))
    disputed_numbers(numbers, compared)
    sensitivity_numbers(numbers, compared, final)
    funnel_numbers(numbers, compared, final)
    results_numbers(numbers, compared, final)


def disputed_numbers(numbers: dict, compared: list[str]) -> None:
    """Agreement among the step 1 readers, the four disputed packets and the 16 ways of reading them."""
    judges = blind_reading.step1_verdicts("judges")
    author = blind_reading.step1_verdicts("author")
    key = read_json("readings/step1/key.json")
    between_judges = blind_reading.cohen_kappa(blind_reading.verdicts_of("judge1"), blind_reading.verdicts_of("judge2"))
    with_author = blind_reading.cohen_kappa(judges, author)
    numbers["judges packets"] = between_judges["packets"]
    numbers["judges cases"] = len({entry["case_id"] for entry in key.values()})
    numbers["judges agreeing"] = between_judges["agreeing"]
    numbers["judges kappa"] = between_judges["kappa"]
    numbers["author packets"] = with_author["packets"]
    numbers["author agreeing"] = with_author["agreeing"]
    numbers["author kappa"] = with_author["kappa"]
    cve_by_case = {}
    for case in read_json("cwebench_cases.json"):
        cve_by_case[case["case_id"]] = case["slug"].split("_")[-2]  # slug: owner__repository_CVE_version
    disputed = {}
    for packet in author:
        if author[packet] != judges[packet]:
            case_name = DISPUTED_CASES[cve_by_case[key[packet]["case_id"]]]
            disputed[case_name] = packet
    numbers["disputed packets"] = len(disputed)
    for name, packet in disputed.items():
        case_id = key[packet]["case_id"]
        condition = "Navigation" if key[packet]["condition"] == STEP1_NAVIGATION else "Reference"
        before = pairing(blind_reading.step1_detections(judges), case_id)
        after = pairing(blind_reading.step1_detections(blind_reading.step1_verdicts("final")), case_id)
        numbers[f"dispute {name}"] = f"{condition}: {before} -> {after}"
    readings = {"judges": (), "author": tuple(disputed)}
    readings["coarse"] = COARSE_BY_AUTHOR
    readings["fine"] = tuple(name for name in disputed if name not in COARSE_BY_AUTHOR)
    for name in disputed:
        readings[f"undoing {name}"] = tuple(other for other in disputed if other != name)
    for reading, taken_from_author in readings.items():
        verdicts = dict(judges)
        for name in taken_from_author:
            verdicts[disputed[name]] = author[disputed[name]]
        detections = blind_reading.step1_detections(verdicts)
        put_comparison(numbers, f"reading {reading}", step1_comparison(detections, compared))
    numbers["readings with p below 0.05"] = significant_readings(judges, author, disputed, compared)


def pairing(detected: dict, case_id: str) -> str:
    """Return how a case pairs: both, navigation only, reference only or neither."""
    by_navigation = case_id in detected[STEP1_NAVIGATION]
    by_reference = case_id in detected[STEP1_REFERENCE]
    if by_navigation and by_reference:
        return "both"
    if by_navigation:
        return "navigation only"
    if by_reference:
        return "reference only"
    return "neither"


def significant_readings(judges: dict, author: dict, disputed: dict, compared: list[str]) -> int:
    """Return how many of the 16 ways of taking each disputed verdict from the judges or the author give p < 0.05."""
    names = sorted(disputed)
    significant = 0
    for from_author in itertools.product((False, True), repeat=len(names)):
        verdicts = dict(judges)
        for name, is_from_author in zip(names, from_author, strict=False):
            if is_from_author:
                verdicts[disputed[name]] = author[disputed[name]]
        if step1_comparison(blind_reading.step1_detections(verdicts), compared)["p"] < 0.05:
            significant += 1
    return significant


def sensitivity_numbers(numbers: dict, compared: list[str], final: dict) -> None:
    """Table tab:nav-sensitivity: planned sensitivity analyses, secondary measures and the family bootstrap."""
    funnel = read_json("outputs/cwebench_funnel.json")
    cases = {case["case_id"]: case for case in read_json("cwebench_cases.json")}
    first_of_input = {}
    for case_id in compared:
        identical_input = (cases[case_id]["snapshot_sha256"], cases[case_id]["cwe_id"])
        first_of_input.setdefault(identical_input, case_id)
    merged = list(first_of_input.values())
    on_default_branch = [case_id for case_id in compared if funnel["cases"][case_id]["fix_on_default_branch"]]
    finished = []
    for case_id in compared:
        if all(funnel["reviews"][condition][case_id]["finished"] for condition in funnel["reviews"]):
            finished.append(case_id)
    not_recalled = [case_id for case_id in compared if not funnel["cases"][case_id]["recalled_by_probe"]]
    put_comparison(numbers, "sensitivity merged", step1_comparison(final, merged))
    put_comparison(numbers, "sensitivity default branch", step1_comparison(final, on_default_branch))
    put_comparison(numbers, "sensitivity finished", step1_comparison(final, finished))
    put_comparison(numbers, "sensitivity not recalled", step1_comparison(final, not_recalled))
    top_three = blind_reading.step1_detections(blind_reading.step1_verdicts("final"), top=3)
    put_comparison(numbers, "sensitivity top three", step1_comparison(top_three, compared))
    same_or_related = (blind_reading.SAME, blind_reading.RELATED)
    related = blind_reading.step1_detections(blind_reading.step1_verdicts("final"), levels=same_or_related)
    put_comparison(numbers, "secondary same or related", step1_comparison(related, compared))
    put_comparison(numbers, "secondary file level", step1_comparison(matcher_file_level(), compared))
    proposed = {}
    for condition in funnel["reviews"]:
        reviews = funnel["reviews"][condition]
        proposed[condition] = {case_id for case_id, review in reviews.items() if review["proposed"]}
    put_comparison(numbers, "secondary proposed", step1_comparison(proposed, compared))
    bootstrap = family_bootstrap(compared, final, funnel)
    numbers["bootstrap difference"] = bootstrap["difference"]
    numbers["bootstrap low"] = bootstrap["low"]
    numbers["bootstrap high"] = bootstrap["high"]


def matcher_file_level() -> dict:
    """Return {condition: cases with a confirmed hypothesis naming a fix file}, every confirmed one counted."""
    detected = {}
    for condition in (STEP1_REFERENCE, STEP1_NAVIGATION):
        found = score.detected(score.detections(condition, cap=None), "file")
        detected[condition] = {case_id for case_id, is_found in found.items() if is_found}
    return detected


def family_bootstrap(compared: list[str], final: dict, funnel: dict) -> dict:
    """Return the detection-rate difference and its 95% interval over 10,000 resamples of repository families."""
    rows_by_family = collections.defaultdict(list)
    for case_id in compared:
        row = (case_id in final[STEP1_NAVIGATION], case_id in final[STEP1_REFERENCE])
        rows_by_family[funnel["cases"][case_id]["family"]].append(row)
    families = sorted(rows_by_family)
    generator = random.Random(BOOTSTRAP_SEED)
    differences = []
    for _ in range(BOOTSTRAP_REPETITIONS):
        rows = []
        for family in generator.choices(families, k=len(families)):
            rows.extend(rows_by_family[family])
        differences.append(rate_difference(rows))
    all_rows = []
    for family in families:
        all_rows.extend(rows_by_family[family])
    cut_points = statistics.quantiles(differences, n=40, method="inclusive")
    return {"difference": rate_difference(all_rows), "low": cut_points[0], "high": cut_points[-1]}


def rate_difference(rows: list[tuple[bool, bool]]) -> float:
    """Return the navigation detection rate minus the reference's over (navigation, reference) rows."""
    wins = 0
    losses = 0
    for navigation, reference in rows:
        wins += navigation and not reference
        losses += reference and not navigation
    return (wins - losses) / len(rows)


def funnel_numbers(numbers: dict, compared: list[str], final: dict) -> None:
    """Table tab:nav-funnel and the sentences around it."""
    funnel = read_json("outputs/cwebench_funnel.json")["reviews"]
    names = {STEP1_REFERENCE: "reference", STEP1_NAVIGATION: "navigation"}
    for condition, name in names.items():
        reviews = [funnel[condition][case_id] for case_id in compared]
        numbers[f"funnel {name} compared"] = len(reviews)
        for stage in ("has_graph_node", "reached_model", "proposed", "reviewed", "confirmed"):
            numbers[f"funnel {name} {stage}"] = sum(1 for review in reviews if review[stage])
        for channel in ("hound_block", "search_code", "read_file"):
            numbers[f"funnel {name} through {channel}"] = sum(1 for review in reviews if channel in review["channels"])
        numbers[f"funnel {name} never reached"] = len(reviews) - numbers[f"funnel {name} reached_model"]
        numbers[f"funnel {name} detected"] = len(final[condition])
        unmatched = [case_id for case_id in final[condition] if not funnel[condition][case_id]["confirmed"]]
        numbers[f"funnel {name} detected without method match"] = len(unmatched)
    comparison = step1_comparison(final, compared)
    navigation_found = final[STEP1_NAVIGATION]
    reference_found = final[STEP1_REFERENCE]
    wins = []
    losses = []
    for case_id in compared:
        if case_id in navigation_found and case_id not in reference_found:
            wins.append(case_id)
        if case_id in reference_found and case_id not in navigation_found:
            losses.append(case_id)
    assert len(wins) == comparison["wins"] and len(losses) == comparison["losses"]
    new_actions_only = [case_id for case_id in wins if reached_only_through_new_actions(funnel, case_id)]
    numbers["navigation only cases reached only through new actions"] = len(new_actions_only)
    navigation_reviews = funnel[STEP1_NAVIGATION]
    numbers["of them without a node"] = sum(
        1 for case_id in new_actions_only if not navigation_reviews[case_id]["has_graph_node"])
    numbers["reference only cases also reached with navigation"] = sum(
        1 for case_id in losses if navigation_reviews[case_id]["reached_model"])


def reached_only_through_new_actions(funnel: dict, case_id: str) -> bool:
    """Tell whether the fix code reached the model only through search_code or read_file, in neither condition
    through Hound's code blocks."""
    navigation = funnel[STEP1_NAVIGATION][case_id]
    reference = funnel[STEP1_REFERENCE][case_id]
    through_blocks = "hound_block" in navigation["channels"] or reference["reached_model"]
    return navigation["reached_model"] and not through_blocks


def results_numbers(numbers: dict, compared: list[str], final: dict) -> None:
    """Tables tab:nav-results and tab:nav-breakdown."""
    funnel = read_json("outputs/cwebench_funnel.json")
    file_level = matcher_file_level()
    names = {STEP1_REFERENCE: "reference", STEP1_NAVIGATION: "navigation"}
    for condition, name in names.items():
        found = score.detections(condition, cap=None)
        reviews = funnel["reviews"][condition]
        numbers[f"results {name} detected"] = len(final[condition])
        numbers[f"results {name} file-level cases"] = len(file_level[condition])
        numbers[f"results {name} confirmed"] = sum(found[case_id]["confirmed"] for case_id in compared)
        numbers[f"results {name} no fix file"] = sum(found[case_id]["off_target"] for case_id in compared)
        input_tokens = sum(reviews[case_id]["input_tokens"] for case_id in compared)
        output_tokens = sum(reviews[case_id]["output_tokens"] for case_id in compared)
        numbers[f"results {name} input tokens millions"] = input_tokens / 1e6
        numbers[f"results {name} output tokens millions"] = output_tokens / 1e6
        numbers[f"results {name} cost USD"] = sum(reviews[case_id]["microusd"] for case_id in compared) / 1e6
    for action in ("search_code", "read_file", "list_files"):
        calls = 0
        for case_id in compared:
            calls += funnel["reviews"][STEP1_NAVIGATION][case_id]["action_counts"].get(action, 0)
        numbers[f"navigation calls to {action}"] = calls
    cases = {case["case_id"]: case for case in read_json("cwebench_cases.json")}
    groups = collections.defaultdict(list)
    for case_id in compared:
        groups[cases[case_id]["cwe_id"]].append(case_id)
    sizes_and_cases = sorted((funnel["cases"][case_id]["snapshot_bytes"], case_id) for case_id in compared)
    for rank, (_, case_id) in enumerate(sizes_and_cases):
        groups[SIZE_THIRDS[rank * 3 // len(sizes_and_cases)]].append(case_id)
    for group, members in groups.items():
        numbers[f"breakdown {group} cases"] = len(members)
        for condition, name in names.items():
            numbers[f"breakdown {group} {name}"] = sum(1 for case_id in members if case_id in final[condition])
    numbers["breakdown smallest third up to MB"] = funnel["cases"][groups["smallest third"][-1]]["snapshot_bytes"] / 1e6
    numbers["breakdown largest third over MB"] = funnel["cases"][groups["middle third"][-1]]["snapshot_bytes"] / 1e6


# ---- steps 4 to 7 ------------------------------------------------------------------------------

def shortlist_numbers(numbers: dict) -> None:
    """Tables tab:step4 / tab:fileshort-fresh and tab:step57 / tab:fileshort-eval, and the readings."""
    put_comparison(numbers, "new shortlist vs reference", method_comparison("new_shortlist", "new_reference"))
    put_comparison(numbers, "new second run vs reference", method_comparison("new_shortlist_run2", "new_reference"))
    hound_on_shortlist = method_comparison("new_hound_on_shortlist", "new_reference")
    put_comparison(numbers, "new hound on shortlist vs reference", hound_on_shortlist)
    shortlist_vs_hound_on_shortlist = method_comparison("new_shortlist", "new_hound_on_shortlist")
    put_comparison(numbers, "new shortlist vs hound on shortlist", shortlist_vs_hound_on_shortlist)
    put_comparison(numbers, "new navigation vs reference", method_comparison("new_navigation", "new_reference"))
    put_comparison(numbers, "new blind reading", blind_reading.reading_comparison("step4"))
    put_comparison(numbers, "new fixed code", method_comparison("new_shortlist", "new_shortlist_fixed_code"))
    numbers["new cases"] = len(read_json("new_cases.json"))
    numbers["new graph failures"] = numbers["new cases"] - numbers["new shortlist vs reference pairs"]
    numbers["new off-target shortlist"] = off_target("new_shortlist")
    numbers["new off-target reference"] = off_target("new_reference")
    shortlist = score.detections("new_shortlist")
    shortlist_confirmed = sum(found["confirmed"] for found in shortlist.values())
    numbers["new confirmed per case shortlist"] = shortlist_confirmed / len(shortlist)
    agreement = blind_reading.agreement("step4", "A")
    numbers["new blind labels"] = agreement["items"]
    numbers["new blind labels agreeing"] = agreement["same"]
    for arm, counts in blind_reading.off_target_labels().items():
        numbers[f"new off-target sample {arm} items"] = counts["items"]
        numbers[f"new off-target sample {arm} plausible"] = counts["plausible"]
        numbers[f"new off-target sample {arm} false positives"] = counts["false_positive"]
    paired = set(score.outputs("new_reference"))
    unfiltered = method_comparison("new_shortlist", "new_reference")["first"]
    filtered = method_comparison("new_shortlist", "new_reference", filtered=True)["first"]
    numbers["verifier kept percent"] = round(100 * filtered / unfiltered)
    off_target_after = off_target("new_shortlist", filtered=True, cases=paired)
    off_target_before = off_target("new_shortlist", cases=paired)
    numbers["verifier cut percent"] = round(100 * (1 - off_target_after / off_target_before))
    cwebench_numbers(numbers)


def cwebench_numbers(numbers: dict) -> None:
    """Steps 5 to 7 on the evaluation cases of CWE-Bench-Java."""
    reduced = "cwebench_reference_reduced"
    default = "cwebench_reference_default"
    shortlist = "cwebench_shortlist"
    put_comparison(numbers, "eval filtered vs reduced", method_comparison(shortlist, reduced, filtered=True))
    put_comparison(numbers, "eval shortlist vs reduced", method_comparison(shortlist, reduced))
    put_comparison(numbers, "eval default vs reduced", method_comparison(default, reduced))
    put_comparison(numbers, "eval shortlist vs default", method_comparison(shortlist, default))
    put_comparison(numbers, "eval filtered vs default", method_comparison(shortlist, default, filtered=True))
    put_comparison(numbers, "eval shortlist vs default file level", method_comparison(shortlist, default, level="file"))
    numbers["eval off-target filtered"] = off_target(shortlist, filtered=True)
    numbers["eval off-target shortlist"] = off_target(shortlist)
    numbers["eval off-target reduced"] = off_target(reduced)
    numbers["eval off-target default"] = off_target(default)
    funnel = read_json("outputs/cwebench_funnel.json")
    fix_nodes = funnel["default_graph_fix_node"]
    numbers["eval default graph fix nodes"] = sum(1 for has_node in fix_nodes.values() if has_node)
    numbers["eval default graph cases"] = len(funnel["default_graph_fix_node"])
    numbers["eval default cases out"] = numbers["eval default graph cases"] - numbers["eval shortlist vs default pairs"]
    put_comparison(numbers, "eval blind reading", blind_reading.reading_comparison("step7"))
    put_comparison(numbers, "eval at least one yes", blind_reading.reading_comparison("step7", readers_needed=1))
    yes_or_partial = blind_reading.reading_comparison("step7", accepted=("yes", "partial"))
    put_comparison(numbers, "eval yes or partial", yes_or_partial)
    key = blind_reading.shipped_key("step7", "C")
    numbers["eval blind cases"] = len({entry["case_id"] for entry in key.values()})
    numbers["eval blind hypotheses"] = len(key)
    numbers["eval blind agreeing"] = blind_reading.agreement("step7", "C")["same"]
    hits = blind_reading.matcher_hits("step7")
    numbers["eval blind default credited"] = hits["reference_5x3"]["credited"]
    numbers["eval blind default kept"] = hits["reference_5x3"]["both_yes"]
    numbers["eval blind shortlist credited"] = hits["fileshort"]["credited"]
    numbers["eval blind shortlist kept"] = hits["fileshort"]["both_yes"]
    shortlist_found = score.detected(score.detections(shortlist))
    default_found = score.detected(score.detections(default))
    solid = blind_reading.solid_detections("step7")
    matcher_wins = []
    for case_id in default_found:
        if shortlist_found[case_id] and not default_found[case_id]:
            matcher_wins.append(case_id)
    numbers["eval matcher shortlist-only cases"] = len(matcher_wins)
    solid_shortlist = solid["fileshort"]
    numbers["eval matcher shortlist-only cases kept"] = sum(1 for case_id in matcher_wins if case_id in solid_shortlist)


# ---- comparison with the thesis ------------------------------------------------------------------

def shown_like(expected, value) -> str:
    """Return a computed value written as the thesis writes the expected one (same decimals)."""
    if isinstance(expected, str) and isinstance(value, (int, float)) and not isinstance(value, bool):
        decimals = len(expected.split(".")[1]) if "." in expected else 0
        return f"{value:.{decimals}f}"
    return str(value)


def main() -> None:
    numbers = {}
    context_numbers(numbers)
    reasoning_numbers(numbers)
    navigation_numbers(numbers)
    shortlist_numbers(numbers)
    counts = collections.Counter()
    for entry in read_json("expected_numbers.json"):
        label, name, expected = entry["label"], entry["name"], entry["value"]
        if "skip" in entry:
            status, detail = "SKIP", f"expected {expected}, not recomputable: {entry['skip']}"
        elif name not in numbers:
            status, detail = "FAIL", f"expected {expected}, got nothing (no such number is computed)"
        else:
            computed = shown_like(expected, numbers[name])
            status = "OK" if computed == str(expected) else "FAIL"
            detail = f"expected {expected}, got {computed}"
        counts[status] += 1
        print(f"{status} {label} {name}: {detail}")
    print(f"{counts['OK']} OK, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()

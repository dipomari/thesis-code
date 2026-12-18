"""Steps 1, 4 and 7: the readings that decided which detections describe the known vulnerability.

    python blind_reading.py packets step4|step7 FOLDER
    python blind_reading.py tally step4|step7

`packets` rebuilds the blind packets of step 4 (batch A: every case where either condition's first three
confirmed hypotheses name a fixed method; batch B: 30 off-target hypotheses per condition) or of step 7
(batch C, the same rule as batch A) from data/outputs and the labels, shuffled with the study's seed, and
writes them with the hidden key to FOLDER. The advisory and fix-diff texts come from the shipped packets.
`tally` counts the readers' labels: a detection is solid when both readers said "yes". In step 7 only the
hypotheses the matcher had credited count. Step 1's reading (two judges, a third where they differed, the
author on the packets read as the same or related) is counted by `step1_detections`.
"""
import argparse
import json
import random
import sys
from pathlib import Path

KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
import score  # noqa: E402

READERS = ("r1", "r2")
OFF_TARGET_SAMPLE = 30
READINGS = {
    "step4": {"seed": "blind-2026-12-10", "batch": "A", "credited_only": False, "hound_arm": "reference",
              "arms": {"reference": "new_reference", "fileshort": "new_shortlist"}},
    "step7": {"seed": "blind-5x3-2026-12-10", "batch": "C", "credited_only": True, "hound_arm": "reference_5x3",
              "arms": {"reference_5x3": "cwebench_reference_default", "fileshort": "cwebench_shortlist"}},
}
SHORTLIST_ARM = "fileshort"
STEP1_JUDGES = ("judge1", "judge2", "judge3")
SAME = "misma"
RELATED = "relacionada"
STEP1_VERDICTS = (SAME, RELATED, "distinta")


# ---- the hidden key and the readers' labels -----------------------------------------------------

def shipped_key(reading: str, batch: str) -> dict:
    """Return {item: {"case_id", "arm", ...}} of one batch of a shipped blind reading."""
    key = score.read_json(f"readings/{reading}/key.json")
    if reading == "step4":
        return key[batch]
    return key


def reader_labels(reading: str, batch: str) -> dict:
    """Return {reader: {item: label}} for one batch."""
    labels = {}
    for reader in READERS:
        answers = score.read_json(f"readings/{reading}/{reader}.json")
        if reading == "step4":
            answers = answers[batch]
        labels[reader] = {item: answer["label"] for item, answer in answers.items()}
    return labels


def shipped_packets(reading: str) -> list[dict]:
    """Return the packets with a hypothesis per item (batch A of step 4, or step 7's batch C)."""
    if reading == "step4":
        return score.read_json("readings/step4/packets_A.json")
    return score.read_json("readings/step7/packets.json")


def case_texts(reading: str) -> dict:
    """Return {case_id: {"advisory", "fix_patches"}} from the shipped packets, through the key."""
    key = shipped_key(reading, READINGS[reading]["batch"])
    texts = {}
    for packet in shipped_packets(reading):
        case_id = key[f"{packet['packet']}/H1"]["case_id"]
        texts[case_id] = {"advisory": packet["advisory"], "fix_patches": packet["fix_patches"]}
    return texts


# ---- building the packets -------------------------------------------------------------------------

def shown(hypothesis: dict) -> str:
    """Return the text a reader sees: title, body and reasoning, in the same form for both conditions.

    The AFFECTED NODES line is dropped because graph node ids reveal which condition wrote the hypothesis.
    """
    body = hypothesis.get("details") or hypothesis.get("description") or ""
    kept_lines = []
    for line in body.splitlines():
        if not line.startswith("AFFECTED NODES:"):
            kept_lines.append(line)
    body = "\n".join(kept_lines)
    if "REASONING:" not in body:
        body += f"\nREASONING: {hypothesis.get('reasoning', '')}"
    return f"Title: {hypothesis['title']}\n{body}".strip()


def build_packets(reading: str) -> dict:
    """Return the packets and hidden keys of a blind reading, as the study drew them with its seed."""
    settings = READINGS[reading]
    generator = random.Random(settings["seed"])
    outputs_by_arm = {}
    for arm, condition in settings["arms"].items():
        outputs_by_arm[arm] = score.outputs(condition)
    labels = score.labels_for(settings["arms"][SHORTLIST_ARM])
    texts = case_texts(reading)
    shared = sorted(set(outputs_by_arm[SHORTLIST_ARM]) & set(outputs_by_arm[settings["hound_arm"]]))
    packets = []
    key = {}
    off_target_pool = {arm: [] for arm in settings["arms"]}
    for case_id in shared:
        locations = score.matchable_locations(labels[case_id])
        items = []
        any_credit = False
        for arm, by_case in outputs_by_arm.items():
            for hypothesis in by_case[case_id]:
                if not score.match(hypothesis, locations)["file"]:
                    off_target_pool[arm].append((case_id, hypothesis))
            for rank, hypothesis in enumerate(by_case[case_id][:score.CAP], 1):
                credited = score.match(hypothesis, locations)["method"]
                any_credit = any_credit or credited
                items.append((arm, rank, credited, hypothesis))
        if not any_credit:
            continue
        generator.shuffle(items)
        name = f"{settings['batch']}{len(packets) + 1:02d}"
        case_text = texts.get(case_id, {"advisory": "", "fix_patches": ""})
        packet = {"packet": name, "advisory": case_text["advisory"], "fix_patches": case_text["fix_patches"],
                  "hypotheses": {}}
        for index, (arm, rank, credited, hypothesis) in enumerate(items, 1):
            packet["hypotheses"][f"H{index}"] = shown(hypothesis)
            key[f"{name}/H{index}"] = {"case_id": case_id, "arm": arm, "rank": rank, "matcher_method": credited}
        packets.append(packet)
    built = {settings["batch"]: {"packets": packets, "key": key}}
    if reading == "step4":
        built["B"] = off_target_batch(generator, off_target_pool)
    return built


def off_target_batch(generator: random.Random, pool: dict) -> dict:
    """Return batch B of step 4: a seeded sample of 30 off-target hypotheses per condition, shuffled.

    shortcut: the item names the shortlist's file only; the study also derived Hound's file from the
    snapshot, which is not shipped.
    """
    sampled = []
    for arm, candidates in pool.items():
        for case_id, hypothesis in generator.sample(candidates, min(OFF_TARGET_SAMPLE, len(candidates))):
            sampled.append((arm, case_id, hypothesis))
    generator.shuffle(sampled)
    packets = []
    key = {}
    for index, (arm, case_id, hypothesis) in enumerate(sampled, 1):
        item = f"B{index:02d}"
        packets.append({"item": item, "file": hypothesis.get("file"), "hypothesis": shown(hypothesis)})
        key[item] = {"case_id": case_id, "arm": arm}
    return {"packets": packets, "key": key}


# ---- tallying steps 4 and 7 -----------------------------------------------------------------------

def solid_detections(reading: str, accepted: tuple[str, ...] = ("yes",), readers_needed: int = 2) -> dict:
    """Return {arm: cases} where enough readers gave an accepted label to one of the arm's read hypotheses."""
    settings = READINGS[reading]
    labels = reader_labels(reading, settings["batch"])
    detected = {arm: set() for arm in settings["arms"]}
    for item, entry in shipped_key(reading, settings["batch"]).items():
        if settings["credited_only"] and not entry["matcher_method"]:
            continue
        accepting_readers = 0
        for reader in READERS:
            if labels[reader][item] in accepted:
                accepting_readers += 1
        if accepting_readers >= readers_needed:
            detected[entry["arm"]].add(entry["case_id"])
    return detected


def reading_comparison(reading: str, accepted: tuple[str, ...] = ("yes",), readers_needed: int = 2) -> dict:
    """Return the paired test of the shortlist against Hound over the cases both ran, counting solid detections."""
    arms = READINGS[reading]["arms"]
    hound_arm = READINGS[reading]["hound_arm"]
    detected = solid_detections(reading, accepted, readers_needed)
    shortlist_cases = score.outputs(arms[SHORTLIST_ARM])
    hound_cases = score.outputs(arms[hound_arm])
    shortlist = {case_id: case_id in detected[SHORTLIST_ARM] for case_id in shortlist_cases}
    hound = {case_id: case_id in detected[hound_arm] for case_id in hound_cases}
    return score.compare(shortlist, hound)


def agreement(reading: str, batch: str) -> dict:
    """Return how many items a batch has and on how many the two readers gave the same label."""
    labels = reader_labels(reading, batch)
    same = 0
    for item in shipped_key(reading, batch):
        if labels["r1"][item] == labels["r2"][item]:
            same += 1
    return {"items": len(shipped_key(reading, batch)), "same": same}


def matcher_hits(reading: str) -> dict:
    """Return per arm how many read hypotheses the matcher credited and how many of them both readers said yes to."""
    settings = READINGS[reading]
    labels = reader_labels(reading, settings["batch"])
    hits = {arm: {"credited": 0, "both_yes": 0} for arm in settings["arms"]}
    for item, entry in shipped_key(reading, settings["batch"]).items():
        if entry["matcher_method"]:
            hits[entry["arm"]]["credited"] += 1
            if labels["r1"][item] == "yes" and labels["r2"][item] == "yes":
                hits[entry["arm"]]["both_yes"] += 1
    return hits


def off_target_labels() -> dict:
    """Return per arm of step 4's batch B how many items both readers called plausible or a false positive."""
    labels = reader_labels("step4", "B")
    counts = {}
    for item, entry in shipped_key("step4", "B").items():
        arm_counts = counts.setdefault(entry["arm"], {"items": 0, "plausible": 0, "false_positive": 0})
        arm_counts["items"] += 1
        for label in ("plausible", "false_positive"):
            if labels["r1"][item] == label and labels["r2"][item] == label:
                arm_counts[label] += 1
    return counts


# ---- step 1 -----------------------------------------------------------------------------------

def step1_verdicts(reader: str) -> dict:
    """Return {packet: verdict} of step 1 for "final", "author" or "judges" (the first two judges where they
    agree, the third where they differ)."""
    if reader == "final":
        return score.read_json("readings/step1/final_verdicts.json")
    if reader == "author":
        return verdicts_of("author")
    first = verdicts_of("judge1")
    second = verdicts_of("judge2")
    third = verdicts_of("judge3")
    judged = {}
    for packet in first:
        if first[packet] == second[packet]:
            judged[packet] = first[packet]
        else:
            judged[packet] = third[packet]
    return judged


def verdicts_of(reader: str) -> dict:
    """Return {packet: verdict} of one step 1 reader's file."""
    readings = score.read_json(f"readings/step1/{reader}.json")
    return {packet: entry["verdict"] for packet, entry in readings.items()}


def step1_detections(verdicts: dict, levels: tuple[str, ...] = (SAME,), top: int | None = None) -> dict:
    """Return {condition: cases} with a confirmed hypothesis (among the `top` most confident) read at a level."""
    detected = {"cwebench_reference_reduced": set(), "cwebench_navigation": set()}
    for packet, entry in score.read_json("readings/step1/key.json").items():
        if top is not None and entry["rank"] > top:
            continue
        if verdicts[packet] in levels:
            detected[entry["condition"]].add(entry["case_id"])
    return detected


def cohen_kappa(first: dict, second: dict) -> dict:
    """Return how many packets two step 1 readers both read, on how many they agree, and Cohen's kappa."""
    shared = sorted(set(first) & set(second))
    agreeing = 0
    for packet in shared:
        if first[packet] == second[packet]:
            agreeing += 1
    observed = agreeing / len(shared)
    expected = 0.0
    for verdict in STEP1_VERDICTS:
        first_share = sum(1 for packet in shared if first[packet] == verdict) / len(shared)
        second_share = sum(1 for packet in shared if second[packet] == verdict) / len(shared)
        expected += first_share * second_share
    return {"packets": len(shared), "agreeing": agreeing, "kappa": (observed - expected) / (1 - expected)}


# ---- command line -----------------------------------------------------------------------------

def tally(reading: str) -> dict:
    """Return the counts the thesis reports for the blind reading of step 4 or step 7."""
    summary = {"agreement": agreement(reading, READINGS[reading]["batch"]), "matcher_hits": matcher_hits(reading),
               "both_yes": reading_comparison(reading)}
    if reading == "step4":
        summary["off_target_sample"] = off_target_labels()
    else:
        summary["at_least_one_yes"] = reading_comparison(reading, readers_needed=1)
        summary["both_yes_or_partial"] = reading_comparison(reading, accepted=("yes", "partial"))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("packets", "tally"))
    parser.add_argument("reading", choices=tuple(READINGS))
    parser.add_argument("folder", nargs="?", type=Path, help="where `packets` writes packets_<batch>.json and key.json")
    options = parser.parse_args()
    if options.action == "tally":
        print(json.dumps(tally(options.reading), indent=1))
        return
    if options.folder is None:
        parser.error("packets needs a FOLDER")
    options.folder.mkdir(parents=True, exist_ok=True)
    keys = {}
    for batch, built in build_packets(options.reading).items():
        (options.folder / f"packets_{batch}.json").write_text(json.dumps(built["packets"], indent=1), encoding="utf-8")
        keys[batch] = built["key"]
    (options.folder / "key.json").write_text(json.dumps(keys, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()

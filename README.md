# Where an open-model auditor loses known vulnerabilities: code and data

1. **Check the numbers (free, offline, about a second).** `check_numbers.py` recomputes the numbers of steps 1
   and 4 to 7 and of the pilot from `data/`.
2. **Rerun the experiments (paid, hours).** The other scripts rerun steps 1 and 4 to 7 with Gemma 4 31B on Ollama
   Cloud. Steps 2 and 3 and the row "Hound on the same ten files" of step 4 cannot be rerun from this folder.

## 1. Check the numbers

```sh
python3.13 check_numbers.py                                   # 467 OK, 0 FAIL, 21 SKIP
python3.13 score.py new_shortlist new_reference               # step 4: 30 vs 17, p = 0.0022
python3.13 blind_reading.py tally step7                       # step 7: 6 vs 7, p = 0.81
```

A `SKIP` is a number this folder cannot give, printed with its reason: costs, the smoke-test and development runs
of step 1, the default graphs that Hound flagged as failed, and one count of an earlier pilot. The labels in the
output are those of the full study record, so some name tables that the thesis does not print.

## 2. Rerun the experiments

Setup, with Ollama signed in to Ollama Cloud (`ollama signin`) and its daemon running:

```sh
python3.13 -m venv .venv
.venv/bin/pip install -r requirements.txt
git clone https://github.com/scabench-org/hound
git -C hound checkout 83ce761952b00d9090ac0911b5e618bf3753087f
```

Hound is used unmodified; `run_hound.py` checks the SHA-256 of every Hound file it loads. To use a clone
elsewhere, set `HOUND_DIR`.

Start every script below as `PYTHONHASHSEED=0 .venv/bin/python -s -P <script>`. Each one stops at `--max-usd`
(default 10 USD). Costs are what the study paid in December 2026.

| Step | Script | Cost | Thesis result |
| --- | --- | --- | --- |
| 1 | `run_hound.py --graph reduced`, then again with `--navigation` | about 6.9 USD | navigation 10, reference 5, p = 0.113 |
| 4, cases | `build_new_cases.py --cwe-bench-java-projects project_info.csv` | free | 107 cases |
| 4, Hound | `run_hound.py --graph new_reduced`, then with `--reference2` and with `--navigation` | about 0.058 USD per case (graph and reference) | reference 17, navigation 7 |
| 4, shortlist | `shortlist.py --cases data/new_cases.json --results results/new_shortlist`; patched code: another `--results` folder and `--fixed-code` | about 0.023 USD per case | shortlist 30, reference 17, p = 0.0022 |
| 5 | `shortlist.py --cases data/cwebench_cases.json --results results/cwebench_shortlist`, then `verifier.py --results results/cwebench_shortlist` | about 4.8 USD | 13 vs 4, p = 0.018 |
| 6 | `run_hound.py --graph default --max-usd 25` | 21.97 USD | shortlist 15, default reference 7, p = 0.019 |
| 7 | `blind_reading.py packets step7 FOLDER`, then two readers | free | 6 vs 7, p = 0.81 |

`project_info.csv` comes from CWE-Bench-Java. `score.py` also takes the outputs file of a new run:

```sh
python3.13 score.py results/reduced/navigation_outputs.json results/reduced/reference_outputs.json
python3.13 score.py results/cwebench_shortlist/outputs.json cwebench_reference_reduced --filtered
```

- **Results will differ.** The hosted model is not guaranteed to be deterministic, so a rerun gives new hypotheses,
  scored by the same rules. Steps 1, 4 and 7 also need a new blind reading.
- **Snapshot path.** Hound writes the snapshot folder into one prompt. To send the study's exact prompts, mount
  case-sensitive volumes named `hcases` (step 1), `hfresh` (step 4) and `hcwe` (step 6) under `/Volumes`.
  Elsewhere, pass `--cases-root FOLDER`; only that line of the prompt changes.

## Data

`data/` holds the cases, their fix locations as separate labels, the hypotheses each condition confirmed, the blind
readings with their keys and the pilot's tables; `data/outputs/README.md` describes every file. The cases come from
CWE-Bench-Java and public GitHub advisories. No repository code is included beyond the fix diffs that the readers saw.

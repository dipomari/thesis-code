# The data behind every reported number

Everything in `data/` except `cwebench_all_cases.csv` was written by the extraction script of the study folders, which only reads them.
Rerunning it writes the same bytes. `check_numbers.py` reads nothing else. JSON files use UTF-8.
Public advisory and diff texts have e-mail addresses and home-folder paths replaced.

## Cases and labels

**`cwebench_cases.json`.** The 87 evaluation cases of CWE-Bench-Java in the study's fixed order (case id,
slug, repository, buggy commit, CWE, SHA-256 of the prepared snapshot). Steps 1 and 5 to 7 use them.

**`cwebench_all_cases.csv`.** All 120 cases of CWE-Bench-Java at commit `afe0ebd`, in CVE order, written from
the study's archived metadata checks and split. Columns: `cve`, `repository`, `cwe`, `split` (development or
evaluation), `java_mb` (non-test Java code of the vulnerable snapshot, millions of bytes), `non_test_java_files`,
`fix_files` (non-test files the fix commits changed), `other_branch` (a fix commit on another branch than the
vulnerable commit), `scoreable`, and `exclusion_reason` for the 18 excluded cases (9 no non-test fix file, 7 fix
file missing from vulnerable snapshot, 1 fix commit before vulnerable commit, 1 unreadable snapshot). Its 87
scoreable evaluation cases are the cases of `cwebench_cases.json`. `check_numbers.py` does not read it.

**`cwebench_labels.json`.** For each of those cases, the fix locations (file, class, method), the methods
the fix added and the first line of each fixed declaration. Only the scorers read the labels.

**`new_cases.json`.** The 107 GitHub-advisory cases of step 4 in the protocol's order-hash order, with the
same fields plus the advisory id, the CVE and the fix commit.

**`new_labels.json`.** The labels of those 107 cases, in the same shape as `cwebench_labels.json`.

**`expected_numbers.json`.** Every number `check_numbers.py` asserts, as the study record prints it, with its
table or section label (see the note on labels in the top-level `README.md`). An entry with a `skip` field cannot be recomputed from this folder (see below).

## Condition outputs (`outputs/`)

Each `<condition>.json` maps a case id to every hypothesis the run confirmed, in the rank order the scoring
used. It keeps only the fields the matcher and the readers use. A case listed with `[]` ran and confirmed
nothing. An absent case did not run or failed. The reason is given with each file below.

**`cwebench_reference_reduced.json`.** Step 1's reference: Hound with the reduced graph budget (two graphs,
one iteration), 86 cases. `c93f561bd46` (xxl-job) is absent because a graph request exceeded the model's
window.

**`cwebench_navigation.json`.** Step 1's navigation condition on the same graphs, 86 cases.
`c93f561bd46` is absent for the same reason.

**`cwebench_shortlist.json`.** Steps 5 to 7: the file shortlist on the evaluation cases, 86 cases. It ran
on step 2's tuning and held-out split (40 + 46 cases), which holds only the cases compared in step 1, so
`c93f561bd46` is absent.

**`cwebench_shortlist_verifier.json`.** Step 5: verifier v1's `keep` or `reject` for each hypothesis of
`cwebench_shortlist.json`, in the same order.

**`cwebench_reference_default.json`.** Step 6: Hound with its default graph budget (five graphs, three
iterations), 83 cases. `c93f561bd46`, `c7cc07b91f0` and `cbc8deb0dce` are absent because their graph
failed. `c2116d9c691` is absent because its review failed after two network errors (HTTP 502).

**`cwebench_funnel.json`.** Step 1's per-case flags, copied from the frozen analysis because they come from
request logs too large to ship. They cover repository family, fix on the default branch, recall by the
memory probe and snapshot size. Per review they give whether a fix file had a graph node, whether the fix
code reached the model and through which channels, and whether a method-level match was proposed, reviewed
and confirmed. They also give whether the review finished, its tokens, cost and navigation action counts,
and whether a fix file had a node in each default-budget graph of step 6.

**`new_reference.json`, `new_reference_run2.json`, `new_navigation.json`.** Step 4: Hound's reference (two
identical runs) and step 1's frozen navigation condition on the new cases, 103 cases each. `c538afcb820`,
`c73fc3369e3`, `ce329c963c7` and `cff416ed257` are absent because their graph failed or was refused.

**`new_shortlist.json`, `new_shortlist_run2.json`.** Step 4: the file shortlist, two identical runs, all
107 cases.

**`new_hound_on_shortlist.json`.** Step 4: Hound given only the shortlist's ten files, 104 cases.
`c73fc3369e3`, `c91a743297e` and `cc81cb9b9af` are absent because their graph failed.

**`new_shortlist_fixed_code.json`.** Step 4's control: the file shortlist on the fixed version of each new
case, all 107 cases.

**`new_shortlist_verifier.json`.** Step 5's development: verifier v1's verdicts on `new_shortlist.json`.
The 73% kept and 58% cut come from it.

## Readings (`readings/`)

**`step1/key.json`.** The hidden key of step 1's reading. It maps each packet to its case, condition and
rank among that condition's confirmed hypotheses.

**`step1/packets.json`.** The 26 packets as the readers saw them.

**`step1/judge1.json`, `step1/judge2.json`, `step1/judge3.json`.** The language-model judges' verdicts
(`misma`, `relacionada`, `distinta`) with their reasons. The third judge read only the packet the first
two disagreed on.

**`step1/author.json`.** The author's verdicts on the 24 packets the judges read as the same or related.

**`step1/final_verdicts.json`.** The verdict that counted for each packet: the judges', except where the
author read a packet and disagreed.

**`step4/key.json`.** The hidden key of step 4's blind reading. Batch A maps each item to its case,
condition, rank and whether the matcher credited it. Batch B maps each off-target item to its case and
condition.

**`step4/packets_A.json`.** Batch A: the advisory, the fix diff and the shuffled first three confirmed
hypotheses of both conditions, one packet per case where either was credited by the matcher.

**`step4/packets_B.json`.** Batch B: 30 off-target hypotheses per condition, each with the file it names.

**`step4/r1.json`, `step4/r2.json`.** The two readers' labels and reasons, per batch: `yes`, `partial` or
`no` for A, and `plausible`, `false_positive` or `undetermined` for B.

**`step7/key.json`, `step7/packets.json`, `step7/r1.json`, `step7/r2.json`.** Step 7's blind reading of
the step 6 primary comparison, in the format of step 4's batch A (batch C).

## The pilot on generated projects (`preliminary/`)

**`cohort_private_key.json`.** The answer key of the 16 generated projects: snapshots per version,
reference card, scope (one module or several). Approved for release.

**`context_assignments.json`.** The frozen assignment of the context experiment's 192 runs to model,
condition and snapshot.

**`context_observations.json`.** The matched observation of each run: state, confirmation of the known
vulnerability, extra findings with their static adjudication.

**`context_terminal.json`.** The context experiment's closing record: calls, cost and start time.

**`context_structural_subgroup.json`.** The five projects where the index found code to add, with
delivery counts per model and condition.

**`context_extra_code_answered_calls.json`.** For each review run of the context experiment, how many
answered requests carried the extra code.

**`proposal_diagnosis.json`.** For the 18 runs with a shared miss, which proposal requests held every line
quoted in the reference card.

**`reasoning_gptoss_summary.json`, `reasoning_gptoss_terminal.json`.** The GPT-OSS reasoning study: runs,
admission gate and usage per condition, and its closing record.

**`reasoning_gemma_summary.json`, `reasoning_gemma_terminal.json`.** The same for the Gemma reasoning
study, with the paired gate and the secondary pairs that include recovered runs.

**`sensitivity.json`.** The recorded, strict and lenient readings of the ten doubtful match decisions of
both reasoning studies.

**`call_record_counts.json`.** Four counts taken from call records too large to ship. They give the failed
GPT-OSS proposals-high runs and how many ended on an incomplete proposal, and Gemma's graph-building calls
and how many were truncated or empty.

## Numbers that cannot be recomputed from this folder

`check_numbers.py` reports these as SKIP:

- The two step 1 tables of the smoke test and the development cases (`tab:nav-smoke`, `tab:nav-dev`),
  the smoke test's cost and a reference review's mean cost there. The smoke and development runs are not
  released.
- Costs that come from spending ledgers or graph logs: the shared graphs of step 1 (3.79 USD), the whole of
  step 1 (10.03 USD), the per-case costs of step 4, steps 5 and 6 (4.8 and 21.97 USD) and the four steps
  together (53 USD). Review costs of step 1 come from `cwebench_funnel.json` and are checked.
- The nine default-budget graphs that "failed natively" in step 6. Only the reviewed cases and the fix-node
  flags are released.
- The pilot of the context experiment (extra code reached the service in 10 of 12 runs), run on earlier
  repositories.
